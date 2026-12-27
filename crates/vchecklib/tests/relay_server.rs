//! The relay example, driven without sockets: a browser starts a request,
//! the test wallet fetches the request object and answers, and the session
//! page shows the report.

#[path = "../examples/relay_server/app.rs"]
mod app;
#[path = "../examples/relay_server/http.rs"]
mod http;
#[path = "support/wallet.rs"]
mod wallet;

use app::{App, Config};
use http::{Request, Response};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use vchecklib::{FixedClock, Policy, RequestSigner, Transaction, Verifier};
use wallet::{answer_request, encrypt, fixture, presentation, presentation_of, request_claims, text, unb64};

const NOW: i64 = 1_798_243_200;
const ORIGIN: &str = "https://verifier.example.org";

/// A directory for dumps that is removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("vchecklib-relay-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn relay(dump: &Path, signed: bool, request_uri_post: bool) -> App {
    relay_fetching(dump, signed, request_uri_post, None)
}

fn relay_fetching(dump: &Path, signed: bool, request_uri_post: bool, fetch: Option<app::Fetch>) -> App {
    let keys = vchecklib::KnownKey::from_jwk_or_set_json(&text("keys/pack-signer-jwk.json")).unwrap();
    let trust = vchecklib::load_trust_pack(&fixture("trust/students.pack.jwt"), &keys, None).unwrap();
    let mut builder = Verifier::builder().fixed_time(NOW).trust_store(trust);
    if signed {
        let signer =
            RequestSigner::from_pem(&text("keys/verifier-es256.pem"), &text("keys/verifier-chain.pem")).unwrap();
        builder = builder.request_signer(signer);
    }
    let config = Config {
        public_url: ORIGIN.into(),
        endpoint: "openid4vp://".into(),
        signed,
        client_id: None,
        query: None,
        encrypt_response: true,
        trusted_authorities: true,
        request_uri_post,
        lifetime_secs: None,
        clock_skew_secs: 60,
        dump: Some(dump.to_path_buf()),
        fetch,
        qr: |_| None,
    };
    App::new(builder.build().unwrap(), Policy::student_eligibility(), Arc::new(FixedClock(NOW)), config)
}

fn send(app: &mut App, method: &str, path: &str, body: &str) -> Response {
    app.handle(&Request {
        method: method.into(),
        path: path.into(),
        content_type: if body.is_empty() { String::new() } else { "application/x-www-form-urlencoded".into() },
        user_agent: "test".into(),
        body: body.as_bytes().to_vec(),
    })
}

fn body(response: &Response) -> String {
    String::from_utf8(response.body.clone()).unwrap()
}

/// Start a session as the browser does: the page path, and the identifier
/// the wallet sees, which is the name of the dumped transaction.
fn start(app: &mut App, dump: &Path) -> (String, String) {
    let before: Vec<_> = std::fs::read_dir(dump).unwrap().map(|e| e.unwrap().file_name()).collect();
    let started = send(app, "POST", "/start", "");
    assert_eq!(started.status, 303);
    let page = started.location.clone().unwrap();
    let id = std::fs::read_dir(dump)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .find(|name| !before.contains(name))
        .and_then(|name| name.to_str()?.strip_suffix(".transaction.json").map(str::to_string))
        .unwrap();
    (page, id)
}

fn stored(dump: &Path, id: &str) -> Transaction {
    Transaction::from_json(&std::fs::read_to_string(dump.join(format!("{id}.transaction.json"))).unwrap()).unwrap()
}

/// What the wallet posts: the student credential, bound to the transaction and encrypted.
fn answer(transaction: &Transaction) -> String {
    let payload = json!({"vp_token": {"student_0": [presentation(transaction, NOW)]}, "state": transaction.state()});
    encrypt(transaction, &payload)
}

#[test]
fn signed_request_and_encrypted_response() {
    let scratch = Scratch::new("signed");
    let mut app = relay(&scratch.0, true, false);
    assert!(body(&send(&mut app, "GET", "/", "")).contains("Start a request"));

    let (page, id) = start(&mut app, &scratch.0);
    let waiting = body(&send(&mut app, "GET", &page, ""));
    assert!(waiting.contains("Waiting for the wallet") && waiting.contains("http-equiv=\"refresh\""));
    // The link names the request URI of this session and nothing else of the request.
    let link = format!("&amp;request_uri=https%3A%2F%2Fverifier.example.org%2Frequest%2F{id}\"");
    assert!(waiting.contains(&link), "{waiting}");
    assert!(waiting.contains("href=\"openid4vp://?client_id=x509_hash%3A"));
    let transaction = stored(&scratch.0, &id);
    assert!(!waiting.contains(transaction.nonce()));

    // The wallet fetches the request object.
    let object = send(&mut app, "GET", &format!("/request/{id}"), "");
    assert_eq!((object.status, object.content_type), (200, "application/oauth-authz-req+jwt"));
    let object = body(&object);
    let claims: Value = serde_json::from_slice(&unb64(object.split('.').nth(1).unwrap())).unwrap();
    assert_eq!(claims["nonce"], transaction.nonce());
    assert_eq!(claims["response_uri"], format!("{ORIGIN}/response/{id}"));
    assert_eq!(claims["response_mode"], "direct_post.jwt");
    assert!(!object.ends_with('\n'));
    // POST was not offered for this request.
    assert_eq!(send(&mut app, "POST", &format!("/request/{id}"), "wallet_nonce=abc").status, 405);

    // Something that is not the wallet's response does not use the request up.
    let stray = send(&mut app, "POST", &format!("/response/{id}"), "response=abc");
    assert_eq!((stray.status, body(&stray).as_str()), (400, r#"{"error":"invalid_request"}"#));
    let still = body(&send(&mut app, "GET", &page, ""));
    assert!(still.contains("Waiting for the wallet") && still.contains("Open in a wallet"), "{still}");
    assert!(still.contains("Response 1: rejected (RESPONSE_DECRYPTION_FAILED)"), "{still}");

    let posted = answer(&transaction);
    let taken = send(&mut app, "POST", &format!("/response/{id}"), &posted);
    assert_eq!((taken.status, taken.content_type, body(&taken).as_str()), (200, "application/json", "{}"));
    // The answer to the wallet does not say what the verifier decided.
    let result = body(&send(&mut app, "GET", &page, ""));
    assert!(result.contains("<h1>The wallet answered</h1>"), "{result}");
    assert!(result.contains("Response 2: accepted (RESPONSE_SATISFIES_REQUEST)"), "{result}");
    assert!(!result.contains("http-equiv=\"refresh\"") && !result.contains("Open in a wallet"));
    assert!(!result.contains(transaction.nonce()));

    // The same response again: refused, and shown.
    assert_eq!(send(&mut app, "POST", &format!("/response/{id}"), &posted).status, 400);
    assert!(body(&send(&mut app, "GET", &page, "")).contains("Response 3: rejected (TRANSACTION_ALREADY_USED)"));
    // No request object for an answered request.
    assert_eq!(send(&mut app, "GET", &format!("/request/{id}"), "").status, 400);

    // The dump holds what arrived, for replaying with the CLI.
    assert_eq!(std::fs::read_to_string(scratch.0.join(format!("{id}.response-2.txt"))).unwrap(), posted);

    // The wallet's identifier does not open the result, and unknown paths are refused.
    assert_eq!(send(&mut app, "GET", &format!("/session/{id}"), "").status, 404);
    assert_eq!(send(&mut app, "POST", "/response/unknown", &posted).status, 404);
    assert_eq!(send(&mut app, "GET", &format!("/response/{id}"), "").status, 405);
    assert_eq!(send(&mut app, "GET", "/favicon.ico", "").status, 404);
}

#[test]
fn request_fetched_with_post() {
    let scratch = Scratch::new("post");
    let mut app = relay(&scratch.0, true, true);
    let (page, id) = start(&mut app, &scratch.0);
    assert!(body(&send(&mut app, "GET", &page, "")).contains("request_uri_method=post"));
    let object = send(&mut app, "POST", &format!("/request/{id}"), "wallet_nonce=qPmxiNFCR3QTm19POc8u");
    assert_eq!((object.status, object.content_type), (200, "application/oauth-authz-req+jwt"));
    let claims = request_claims(&body(&object));
    assert_eq!(claims["wallet_nonce"], "qPmxiNFCR3QTm19POc8u");
    // GET is still answered, without a wallet nonce.
    let fetched = body(&send(&mut app, "GET", &format!("/request/{id}"), ""));
    let plain: Value = serde_json::from_slice(&unb64(fetched.split('.').nth(1).unwrap())).unwrap();
    assert!(plain.get("wallet_nonce").is_none());
    assert_eq!(send(&mut app, "POST", &format!("/request/{id}"), "wallet_nonce=%zz").status, 400);

    // The wallet answers from the request object alone, at the address it names.
    let response_uri = claims["response_uri"].as_str().unwrap();
    assert_eq!(response_uri, format!("{ORIGIN}/response/{id}"));
    let posted = answer_request("openid4vp/response-sdjwt.txt", &claims, NOW);
    assert_eq!(send(&mut app, "POST", response_uri.strip_prefix(ORIGIN).unwrap(), &posted).status, 200);
    let result = body(&send(&mut app, "GET", &page, ""));
    assert!(result.contains("accepted (RESPONSE_SATISFIES_REQUEST)"), "{result}");
    assert_eq!(send(&mut app, "POST", &format!("/request/{id}"), "wallet_nonce=again").status, 400);
}

/// What `--fetch-status` does, with the fixture in place of the network.
fn status_list(url: &str) -> Option<Vec<u8>> {
    (url == "https://issuer.example.edu/statuslists/1").then(|| fixture("status/list-1.jwt"))
}

fn answer_with(response: &str, transaction: &Transaction) -> String {
    let presented = presentation_of(response, transaction, NOW);
    encrypt(transaction, &json!({"vp_token": {"student_0": [presented]}, "state": transaction.state()}))
}

/// An encrypted response whose credential has a status list: the relay
/// fetches the list it reads out of the response, or reports the status as unknown.
#[test]
fn encrypted_response_with_status_list() {
    let scratch = Scratch::new("status");
    let run = |fetch: Option<app::Fetch>, response: &str| {
        let mut app = relay_fetching(&scratch.0, true, false, fetch);
        let (page, id) = start(&mut app, &scratch.0);
        let transaction = stored(&scratch.0, &id);
        let taken = send(&mut app, "POST", &format!("/response/{id}"), &answer_with(response, &transaction));
        (taken.status, body(&send(&mut app, "GET", &page, "")), id)
    };
    let index = |id: &str| scratch.0.join(format!("{id}.response-1.resources.json"));
    let (status, page, id) = run(Some(status_list), "openid4vp/response-status.txt");
    assert_eq!(status, 200);
    assert!(page.contains("accepted (RESPONSE_SATISFIES_REQUEST)") && page.contains("STATUS_VALID"), "{page}");
    // The list that was verified is dumped beside the response, with where
    // it came from and when: enough to replay the run.
    let listed: serde_json::Value = serde_json::from_slice(&std::fs::read(index(&id)).unwrap()).unwrap();
    let file = format!("{id}.response-1.resource-1.bin");
    assert_eq!(listed, json!([{"url": "https://issuer.example.edu/statuslists/1", "file": file, "fetchedAt": NOW}]));
    assert_eq!(std::fs::read(scratch.0.join(&file)).unwrap(), fixture("status/list-1.jwt"));
    #[cfg(unix)]
    for path in [index(&id), scratch.0.join(&file)] {
        let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(path).unwrap().permissions());
        assert_eq!(mode & 0o077, 0, "a dumped list is readable by others");
    }
    let replayed = replay(&scratch.0, &id, &listed);
    assert_eq!((replayed.verdict.as_str(), replayed.code.as_str()), ("accepted", "RESPONSE_SATISFIES_REQUEST"));

    let (status, page, id) = run(Some(status_list), "openid4vp/response-status-revoked.txt");
    assert_eq!(status, 200);
    assert!(page.contains("rejected (RESPONSE_CREDENTIAL_REJECTED)") && page.contains("STATUS_REVOKED"), "{page}");
    assert!(index(&id).exists());
    // Without `--fetch-status`, and when the fetch fails: nothing to dump.
    for fetch in [None, Some((|_| None) as app::Fetch)] {
        let (status, page, id) = run(fetch, "openid4vp/response-status.txt");
        assert_eq!(status, 200);
        assert!(page.contains("incomplete (RESPONSE_CREDENTIAL_INCOMPLETE)"), "{page}");
        assert!(page.contains("STATUS_RESOURCE_REQUIRED"), "{page}");
        assert!(!index(&id).exists());
    }
}

/// Lists are dumped for the responses whose body is, and never over a file
/// that is already there.
#[test]
fn dumped_status_lists_are_limited() {
    let scratch = Scratch::new("status-limits");
    let index = |id: &str, n: usize| scratch.0.join(format!("{id}.response-{n}.resources.json"));
    // The answer is response 5, then response 6.
    for (strays, kept) in [(4, true), (5, false)] {
        let mut app = relay_fetching(&scratch.0, true, false, Some(status_list));
        let (page, id) = start(&mut app, &scratch.0);
        for _ in 0..strays {
            assert_eq!(send(&mut app, "POST", &format!("/response/{id}"), "response=abc").status, 400);
        }
        let answer = answer_with("openid4vp/response-status.txt", &stored(&scratch.0, &id));
        assert_eq!(send(&mut app, "POST", &format!("/response/{id}"), &answer).status, 200);
        let result = body(&send(&mut app, "GET", &page, ""));
        assert!(
            result.contains("accepted (RESPONSE_SATISFIES_REQUEST)") && result.contains("STATUS_VALID"),
            "{result}"
        );
        assert_eq!(index(&id, strays + 1).exists(), kept, "response {}", strays + 1);
        assert_eq!(scratch.0.join(format!("{id}.response-{}.resource-1.bin", strays + 1)).exists(), kept);
    }
    // A file of that name exists: it is left alone and not listed.
    let mut app = relay_fetching(&scratch.0, true, false, Some(status_list));
    let (page, id) = start(&mut app, &scratch.0);
    let taken = scratch.0.join(format!("{id}.response-1.resource-1.bin"));
    std::fs::write(&taken, b"not a list").unwrap();
    let answer = answer_with("openid4vp/response-status.txt", &stored(&scratch.0, &id));
    assert_eq!(send(&mut app, "POST", &format!("/response/{id}"), &answer).status, 200);
    assert!(body(&send(&mut app, "GET", &page, "")).contains("accepted (RESPONSE_SATISFIES_REQUEST)"));
    assert_eq!(std::fs::read(&taken).unwrap(), b"not a list");
    let listed: serde_json::Value = serde_json::from_slice(&std::fs::read(index(&id, 1)).unwrap()).unwrap();
    assert_eq!(listed, json!([]));
}

/// What `vchecklib response` does with a dump: the transaction as it was
/// stored, the body as it arrived, and the lists the index names.
fn replay(dump: &Path, id: &str, listed: &serde_json::Value) -> vchecklib::ResponseReport {
    let mut transaction = stored(dump, id);
    let body = std::fs::read_to_string(dump.join(format!("{id}.response-1.txt"))).unwrap();
    let resources = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| vchecklib::Resource {
            url: entry["url"].as_str().unwrap().to_string(),
            bytes: std::fs::read(dump.join(entry["file"].as_str().unwrap())).unwrap(),
            fetched_at: entry["fetchedAt"].as_i64().unwrap(),
        })
        .collect();
    let context = vchecklib::VerifyContext { resources, ..Default::default() };
    // A verifier of its own: nothing of the relay's session is needed.
    let keys = vchecklib::KnownKey::from_jwk_or_set_json(&text("keys/pack-signer-jwk.json")).unwrap();
    let trust = vchecklib::load_trust_pack(&fixture("trust/students.pack.jwt"), &keys, None).unwrap();
    let verifier = Verifier::builder().fixed_time(NOW).trust_store(trust).build().unwrap();
    verifier
        .verify_response_blocking(
            &mut transaction,
            &vchecklib::ResponseInput::Form(body),
            &Policy::student_eligibility(),
            &context,
        )
        .unwrap()
}

#[test]
fn unsigned_request() {
    let scratch = Scratch::new("unsigned");
    let mut app = relay(&scratch.0, false, false);
    let (page, id) = start(&mut app, &scratch.0);
    let waiting = body(&send(&mut app, "GET", &page, ""));
    assert!(waiting.contains("unsigned, in the URL") && waiting.contains("client_id=redirect_uri%3A"));
    assert_eq!(send(&mut app, "GET", &format!("/request/{id}"), "").status, 404);
    let transaction = stored(&scratch.0, &id);
    assert_eq!(send(&mut app, "POST", &format!("/response/{id}"), &answer(&transaction)).status, 200);
    assert!(body(&send(&mut app, "GET", &page, "")).contains("Response 1: accepted (RESPONSE_SATISFIES_REQUEST)"));
}

/// Whoever knows the response URI can post to it. That must not push the
/// report of the wallet's response off the page, nor fill the disk.
#[test]
fn strays_do_not_hide_the_answer() {
    let scratch = Scratch::new("strays");
    let mut app = relay(&scratch.0, true, false);
    let (page, id) = start(&mut app, &scratch.0);
    for _ in 0..8 {
        assert_eq!(send(&mut app, "POST", &format!("/response/{id}"), "response=abc").status, 400);
    }
    let transaction = stored(&scratch.0, &id);
    assert_eq!(send(&mut app, "POST", &format!("/response/{id}"), &answer(&transaction)).status, 200);
    let result = body(&send(&mut app, "GET", &page, ""));
    assert!(result.contains("Response 5: rejected") && !result.contains("Response 6:"), "{result}");
    assert!(result.contains("Response 9: accepted (RESPONSE_SATISFIES_REQUEST)"), "{result}");
    // Five responses and the transaction.
    assert_eq!(std::fs::read_dir(&scratch.0).unwrap().count(), 6);
}

/// A response is taken for as long as the verifier's clock skew allows, and
/// the page keeps waiting that long; old sessions are forgotten.
#[test]
fn deadlines() {
    let scratch = Scratch::new("deadlines");
    let mut app = relay(&scratch.0, true, false);
    let (page, id) = start(&mut app, &scratch.0);
    let page_at = |app: &mut App, now: i64| {
        app.set_clock(Arc::new(FixedClock(now)));
        send(app, "GET", &page, "")
    };
    assert!(body(&page_at(&mut app, NOW + 360)).contains("Waiting for the wallet"));
    let late = body(&page_at(&mut app, NOW + 361));
    assert!(late.contains("No response was taken before the deadline") && !late.contains("http-equiv"), "{late}");
    assert_eq!(page_at(&mut app, NOW + 300 + 3599).status, 200);
    assert_eq!(page_at(&mut app, NOW + 300 + 3600).status, 404);
    assert_eq!(send(&mut app, "GET", &format!("/request/{id}"), "").status, 404);
}

/// A connection: what the client sent, and what was written back.
struct Wire(std::io::Cursor<Vec<u8>>, Vec<u8>, usize);

impl std::io::Read for Wire {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        // A few bytes at a time: nothing may depend on how a request is split.
        let length = buffer.len().min(self.2);
        self.0.read(&mut buffer[..length])
    }
}

impl std::io::Write for Wire {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.1.extend_from_slice(buffer);
        Ok(buffer.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn read(raw: &str, max_body: usize) -> (Result<Request, u16>, String) {
    read_by(raw, max_body, 3)
}

fn read_by(raw: &str, max_body: usize, step: usize) -> (Result<Request, u16>, String) {
    let mut wire = Wire(std::io::Cursor::new(raw.as_bytes().to_vec()), Vec::new(), step);
    let request = http::read_request(&mut wire, max_body);
    (request, String::from_utf8(wire.1).unwrap())
}

#[test]
fn http_requests() {
    let (request, _) = read(
        "POST /response/abc?x=1 HTTP/1.1\r\nHost: h\r\nContent-Type: Application/X-WWW-Form-Urlencoded\r\n\
         User-Agent: wallet/1\r\nCONTENT-LENGTH: 5\r\n\r\nhello and more",
        100,
    );
    let request = request.ok().unwrap();
    assert_eq!((request.method.as_str(), request.path.as_str()), ("POST", "/response/abc"));
    assert_eq!(request.content_type, "application/x-www-form-urlencoded");
    assert_eq!((request.user_agent.as_str(), request.body.as_slice()), ("wallet/1", b"hello".as_slice()));

    let (request, written) = read("POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nok", 100);
    assert_eq!(request.ok().unwrap().body, b"ok");
    assert_eq!(written, "HTTP/1.1 100 Continue\r\n\r\n");

    let status = |raw: &str| read(raw, 4).0.err();
    assert_eq!(status("GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"), Some(413));
    assert_eq!(status("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"), Some(411));
    assert_eq!(status("POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nab"), Some(400));
    assert_eq!(status("GET http://other/ HTTP/1.1\r\n\r\n"), Some(400));
    assert_eq!(status("garbage\r\n\r\n"), Some(400));
    assert_eq!(status(&format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(20_000))), Some(431));
    assert_eq!(status("GET / HTTP/1.1\r\nContent-Length: -1\r\n\r\n"), Some(400));
    assert_eq!(status("GET / HTTP/1.1\r\nContent-Length: +1\r\n\r\na"), Some(400));
    assert_eq!(status("POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab"), Some(400));
    // The limit on the head does not depend on how the request is read, nor on the body behind it.
    let head = |padding: usize| format!("POST / HTTP/1.1\r\nX: {}\r\nContent-Length: 2\r\n\r\nok", "a".repeat(padding));
    let fixed = head(0).len() - 6;
    for step in [1, 3, 4096] {
        assert_eq!(read_by(&head(16 * 1024 - fixed), 100, step).0.ok().unwrap().body, b"ok");
        assert_eq!(read_by(&head(16 * 1024 - fixed + 1), 100, step).0.err(), Some(431));
    }

    let mut wire = Wire(std::io::Cursor::new(Vec::new()), Vec::new(), 3);
    http::write_response(&mut wire, &Response::see_other("/session/x".into())).unwrap();
    let written = String::from_utf8(wire.1).unwrap();
    assert!(written.starts_with("HTTP/1.1 303 See Other\r\n") && written.contains("\r\nLocation: /session/x\r\n"));
    assert!(written.contains("\r\nCache-Control: no-store\r\n") && written.ends_with("\r\n\r\nsee other\n"));
}
