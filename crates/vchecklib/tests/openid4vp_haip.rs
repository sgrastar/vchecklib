//! Signed requests and encrypted responses, end to end: the verifier makes
//! the request with a key it generates, and a wallet written here against
//! `ring` (not against the SDK's own JOSE code) answers it.

use serde_json::{json, Value};
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use vchecklib::{
    CryptoProvider, Policy, PresentationRequest, PublicKey, ReasonCode, RequestSigner, ResolveError, ResolveFuture,
    Resource, ResourceResolver, ResponseInput, RingProvider, SignatureAlgorithm, Transaction, Verdict, Verifier,
    VerifyContext,
};

const NOW: i64 = 1_798_243_200;
const RESPONSE_URI: &str = "https://verifier.example.org/response";
const REQUEST_URI: &str = "https://verifier.example.org/request/1";
const STATUS_LIST: &str = "https://issuer.example.edu/statuslists/1";

#[path = "support/wallet.rs"]
mod wallet;
use wallet::{answer_request, encrypt, fixture, presentation, presentation_of, request_claims, text, unb64};

fn trust() -> vchecklib::TrustStore {
    let keys = vchecklib::KnownKey::from_jwk_or_set_json(&text("keys/pack-signer-jwk.json")).unwrap();
    vchecklib::load_trust_pack(&fixture("trust/students.pack.jwt"), &keys, None).unwrap()
}

fn signer() -> RequestSigner {
    RequestSigner::from_pem(&text("keys/verifier-es256.pem"), &text("keys/verifier-chain.pem")).unwrap()
}

fn verifier() -> Verifier {
    Verifier::builder().fixed_time(NOW).trust_store(trust()).request_signer(signer()).build().unwrap()
}

fn haip_request() -> PresentationRequest {
    PresentationRequest {
        response_uri: RESPONSE_URI.into(),
        request_uri: Some(REQUEST_URI.into()),
        ..Default::default()
    }
}

#[test]
fn haip_request_and_encrypted_response() {
    let verifier = verifier();
    let policy = Policy::student_eligibility();
    let transaction = verifier.start_presentation(&policy, haip_request()).unwrap();

    // The client identifier is the hash of the certificate, as computed by the fixture generator.
    assert_eq!(transaction.client_id(), text("keys/verifier-client-id.txt").trim());
    assert!(transaction.is_response_encrypted());
    let parameters = transaction.request_parameters();
    assert_eq!(parameters["response_mode"], "direct_post.jwt");
    let metadata = &parameters["client_metadata"];
    assert_eq!(metadata["encrypted_response_enc_values_supported"], json!(["A128GCM", "A256GCM"]));
    let jwk = &metadata["jwks"]["keys"][0];
    assert_eq!((&jwk["alg"], &jwk["use"], &jwk["crv"]), (&json!("ECDH-ES"), &json!("enc"), &json!("P-256")));
    assert!(jwk.get("d").is_none(), "the request must not carry the private key");
    // A key per request.
    let other = verifier.start_presentation(&policy, haip_request()).unwrap();
    assert_ne!(other.request_parameters()["client_metadata"]["jwks"], metadata["jwks"]);

    // The URL only points at the request object.
    let url = transaction.request_url("haip-vp://");
    assert_eq!(
        url,
        format!(
            "haip-vp://?client_id={}&request_uri=https%3A%2F%2Fverifier.example.org%2Frequest%2F1",
            transaction.client_id().replace(':', "%3A")
        )
    );

    // The request object: signed by the key of the certificate it carries.
    let object = verifier.request_object(&transaction, None).unwrap();
    let parts: Vec<&str> = object.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header: Value = serde_json::from_slice(&unb64(parts[0])).unwrap();
    assert_eq!((&header["alg"], &header["typ"]), (&json!("ES256"), &json!("oauth-authz-req+jwt")));
    assert_eq!(header["x5c"].as_array().unwrap().len(), 1);
    assert_eq!(unb64(header["x5c"][0].as_str().unwrap()), fixture("keys/verifier-san-cert.der"));
    assert!(!header["x5c"][0].as_str().unwrap().contains(['-', '_']), "x5c is standard base64");
    let key: Value = serde_json::from_str(&text("keys/verifier-jwk.json")).unwrap();
    let key = PublicKey::EcP256 { x: unb64(key["x"].as_str().unwrap()), y: unb64(key["y"].as_str().unwrap()) };
    let signed = format!("{}.{}", parts[0], parts[1]);
    RingProvider.verify(SignatureAlgorithm::Es256, &key, signed.as_bytes(), &unb64(parts[2])).unwrap();
    let claims: Value = serde_json::from_slice(&unb64(parts[1])).unwrap();
    for (name, value) in &parameters {
        assert_eq!(&claims[name], value, "{name}");
    }
    assert_eq!(claims["aud"], "https://self-issued.me/v2");
    assert_eq!(claims["exp"], NOW + 300);
    assert!(claims.get("wallet_nonce").is_none());
    // POST to the request URI: the wallet's nonce is signed into the request.
    let posted = verifier
        .request_object(&transaction, Some("wallet_metadata=%7B%7D&wallet_nonce=qPmxiNFCR3QTm19POc8u"))
        .unwrap();
    let claims: Value = serde_json::from_slice(&unb64(posted.split('.').nth(1).unwrap())).unwrap();
    assert_eq!(claims["wallet_nonce"], "qPmxiNFCR3QTm19POc8u");
    // Whatever string the wallet chose is echoed (5.10); a body that cannot be read is refused.
    let spaced = verifier.request_object(&transaction, Some("wallet%5Fnonce=a%20b%2Bc")).unwrap();
    let claims: Value = serde_json::from_slice(&unb64(spaced.split('.').nth(1).unwrap())).unwrap();
    assert_eq!(claims["wallet_nonce"], "a b+c");
    assert!(verifier.request_object(&transaction, Some("wallet_nonce=%zz")).is_err());
    assert!(verifier.request_object(&transaction, Some("wallet_nonce=a&wallet_nonce=b")).is_err());
    assert!(verifier.request_object(&transaction, Some("wallet_metadata=%7B%7D")).unwrap().split('.').count() == 3);

    // What is stored holds the private key; what is printed for debugging does not.
    let stored = transaction.to_json_string();
    let stored_value: Value = serde_json::from_str(&stored).unwrap();
    let d = stored_value["responseEncryptionKey"]["d"].as_str().unwrap();
    assert_eq!(unb64(d).len(), 32);
    assert!(!format!("{transaction:?}").contains(d));
    assert!(!url.contains(d));
    for part in object.split('.').take(2) {
        assert!(!String::from_utf8_lossy(&unb64(part)).contains(d), "the request object must not carry the key");
    }
    assert_eq!(transaction.response_key_id(), jwk["kid"].as_str());

    // The wallet answers; the host loads the stored transaction and verifies.
    let payload = json!({"vp_token": {"student_0": [presentation(&transaction, NOW)]}, "state": transaction.state()});
    let body = ResponseInput::Form(encrypt(&transaction, &payload));
    let context = VerifyContext::default();

    // Presentations in the clear are refused, and cost the attempt.
    let mut in_the_clear = Transaction::from_json(&stored).unwrap();
    let clear = ResponseInput::Json(payload.to_string());
    let refused = verifier.verify_response_blocking(&mut in_the_clear, &clear, &policy, &context).unwrap();
    assert_eq!((refused.verdict, refused.code), (Verdict::Rejected, ReasonCode::ResponseNotEncrypted));
    assert!(refused.credentials.is_empty());

    // A response encrypted for another request does not use this one up.
    let mut another = other.clone();
    let stray = verifier.verify_response_blocking(&mut another, &body, &policy, &context).unwrap();
    assert_eq!((stray.verdict, stray.code), (Verdict::Rejected, ReasonCode::ResponseDecryptionFailed));
    assert!(!another.is_used());
    assert!(verifier.response_required_resources(&another, &body, &context).is_empty());

    let mut loaded = Transaction::from_json(&stored).unwrap();
    assert_eq!(loaded, transaction);
    let report = verifier.verify_response_blocking(&mut loaded, &body, &policy, &context).unwrap();
    assert_eq!(
        (report.verdict, report.code),
        (Verdict::Accepted, ReasonCode::ResponseSatisfiesRequest),
        "{:?}",
        report.detail
    );
    assert!(loaded.is_used());
    assert!(!report.to_json().to_string().contains(d));
    // What is stored from now on can no longer decrypt the response.
    let spent = loaded.to_json_string();
    assert!(!spent.contains(d) && !spent.contains("\"d\""), "{spent}");
    assert!(loaded.is_response_encrypted());
    let mut reloaded = Transaction::from_json(&spent).unwrap();
    assert_eq!(reloaded, loaded);
    let replayed = verifier.verify_response_blocking(&mut reloaded, &body, &policy, &context).unwrap();
    assert_eq!(replayed.code, ReasonCode::TransactionAlreadyUsed);
    let replay = verifier.verify_response_blocking(&mut loaded, &body, &policy, &context).unwrap();
    assert_eq!(replay.code, ReasonCode::TransactionAlreadyUsed);
    // No request object for a transaction that was answered.
    assert!(verifier.request_object(&loaded, None).is_err());

    // From the deadline on the request object is no longer served: it would be expired.
    let at =
        |now: i64| Verifier::builder().fixed_time(now).trust_store(trust()).request_signer(signer()).build().unwrap();
    assert!(at(NOW + 299).request_object(&transaction, None).is_ok());
    assert!(at(NOW + 300).request_object(&transaction, None).is_err());
    transaction.request_object(&signer(), None, &RingProvider).unwrap();
}

#[test]
fn defaults_and_refusals() {
    let policy = Policy::student_eligibility();
    let message = |result: Result<Transaction, vchecklib::RequestError>| result.unwrap_err().to_string();

    // Without a signer: unsigned, by value, and still encrypted.
    let plain = Verifier::builder().fixed_time(NOW).trust_store(trust()).build().unwrap();
    let unsigned = PresentationRequest { response_uri: RESPONSE_URI.into(), ..Default::default() };
    let transaction = plain.start_presentation(&policy, unsigned.clone()).unwrap();
    assert_eq!(transaction.client_id(), format!("redirect_uri:{RESPONSE_URI}"));
    assert!(transaction.is_response_encrypted() && transaction.request_uri().is_none());
    assert!(transaction.request_url("openid4vp://").contains("response_mode=direct_post.jwt"));
    assert!(plain.request_object(&transaction, None).is_err());
    let off = PresentationRequest { encrypt_response: Some(false), ..unsigned.clone() };
    let transaction = plain.start_presentation(&policy, off).unwrap();
    assert_eq!(transaction.request_parameters()["response_mode"], "direct_post");
    assert!(transaction.request_parameters()["client_metadata"].get("jwks").is_none());
    assert!(!transaction.to_json_string().contains("responseEncryptionKey"));
    // A request URI means a signed request, which needs the signer.
    assert!(message(plain.start_presentation(&policy, haip_request())).contains("request signer"));
    let hashed = PresentationRequest { client_id: Some(text("keys/verifier-client-id.txt").trim().into()), ..unsigned };
    assert!(message(plain.start_presentation(&policy, hashed)).contains("signed request"));

    // With a signer: the wallet has to fetch the request somewhere.
    let signing = verifier();
    let nowhere = PresentationRequest { request_uri: None, ..haip_request() };
    assert!(message(signing.start_presentation(&policy, nowhere)).contains("request_uri"));
    // An x509_hash identifier that is not the signer's certificate.
    let wrong = PresentationRequest {
        client_id: Some("x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk".into()),
        ..haip_request()
    };
    assert!(message(signing.start_presentation(&policy, wrong)).contains("x509_hash"));
    // x509_san_dns: the response URI must be on that host.
    let san = |name: &str| PresentationRequest { client_id: Some(format!("x509_san_dns:{name}")), ..haip_request() };
    assert!(signing.start_presentation(&policy, san("verifier.example.org")).is_ok());
    assert!(message(signing.start_presentation(&policy, san("other.example.org"))).contains("x509_san_dns"));
    // ... and the name must be in the certificate.
    let elsewhere = PresentationRequest {
        client_id: Some("x509_san_dns:other.example.org".into()),
        response_uri: "https://other.example.org/response".into(),
        ..haip_request()
    };
    assert!(message(signing.start_presentation(&policy, elsewhere)).contains("subjectAltName"));
    // POST to the request URI is announced in the URL.
    let post = PresentationRequest { request_uri_post: true, ..haip_request() };
    let transaction = signing.start_presentation(&policy, post).unwrap();
    assert!(transaction.request_url("openid4vp://").contains("&request_uri_method=post&client_metadata="));

    // Signers that wallets would turn down are refused when the verifier is built.
    let build = |key: &str, chain: &str| {
        let signer = RequestSigner::from_pem(&text(key), &text(chain)).unwrap();
        Verifier::builder().request_signer(signer).build().map(|_| ()).map_err(|e| e.to_string())
    };
    assert!(build("keys/holder-es256.pem", "keys/verifier-chain.pem").unwrap_err().contains("does not belong"));
    assert!(build("keys/issuer-es256.pem", "keys/issuer-es256-cert.pem").unwrap_err().contains("self-signed"));
    assert!(build("keys/issuer-ed25519.pem", "keys/verifier-chain.pem").unwrap_err().contains("P-256"));
    assert!(RequestSigner::from_pem(&text("keys/verifier-es256.pem"), "").is_err());
}

/// The state and reason code of the status check of the only credential in a report.
fn status_check(report: &vchecklib::ResponseReport) -> (String, String) {
    let report = report.to_json();
    let credentials = report["credentials"].as_array().unwrap();
    assert_eq!(credentials.len(), 1, "{report}");
    let found = find_check(&credentials[0]).unwrap_or_else(|| panic!("no status check in {report}"));
    (found["state"].as_str().unwrap().into(), found["code"].as_str().unwrap().into())
}

fn find_check(value: &Value) -> Option<&Value> {
    match value {
        Value::Object(map) if map.get("id") == Some(&json!("credential_status")) => Some(value),
        Value::Object(map) => map.values().find_map(find_check),
        Value::Array(items) => items.iter().find_map(find_check),
        _ => None,
    }
}

/// An encrypted response whose credential names a status list: the URL is
/// inside the JWE, so the list can only be asked for by the transaction
/// that holds the key.
#[test]
fn encrypted_response_with_status_list() {
    let verifier = verifier();
    let policy = Policy::student_eligibility();
    let transaction = verifier.start_presentation(&policy, haip_request()).unwrap();
    let stored = transaction.to_json_string();
    let answer = |fixture: &str| {
        let presented = presentation_of(fixture, &transaction, NOW);
        let payload = json!({"vp_token": {"student_0": [presented]}, "state": transaction.state()});
        ResponseInput::Form(encrypt(&transaction, &payload))
    };
    let body = answer("openid4vp/response-status.txt");
    let list = || Resource { url: STATUS_LIST.into(), bytes: fixture("status/list-1.jwt"), fetched_at: NOW - 60 };
    let supplied = VerifyContext { resources: vec![list()], ..Default::default() };
    let nothing = VerifyContext::default();

    // Asking which lists are needed reads the response without using the transaction up.
    let loaded = Transaction::from_json(&stored).unwrap();
    assert_eq!(verifier.response_required_resources(&loaded, &body, &nothing), [STATUS_LIST]);
    assert!(verifier.response_required_resources(&loaded, &body, &supplied).is_empty());
    assert!(!loaded.is_used());
    // Another request cannot read it, so it learns no URL.
    let other = verifier.start_presentation(&policy, haip_request()).unwrap();
    assert!(verifier.response_required_resources(&other, &body, &nothing).is_empty());

    // Without the list the status is unknown, and the attempt is spent.
    let mut without = Transaction::from_json(&stored).unwrap();
    let report = verifier.verify_response_blocking(&mut without, &body, &policy, &nothing).unwrap();
    assert_eq!((report.verdict, report.code), (Verdict::Incomplete, ReasonCode::ResponseCredentialIncomplete));
    assert_eq!(status_check(&report), ("unknown".into(), "STATUS_RESOURCE_REQUIRED".into()));
    assert!(without.is_used());
    assert!(verifier.response_required_resources(&without, &body, &nothing).is_empty());

    // With the list: accepted.
    let mut with = Transaction::from_json(&stored).unwrap();
    let report = verifier.verify_response_blocking(&mut with, &body, &policy, &supplied).unwrap();
    assert_eq!(
        (report.verdict, report.code),
        (Verdict::Accepted, ReasonCode::ResponseSatisfiesRequest),
        "{:?}",
        report.detail
    );
    assert_eq!(status_check(&report), ("passed".into(), "STATUS_VALID".into()));
    assert!(!report.to_json().to_string().contains(STATUS_LIST), "a report does not repeat the URL of a list");

    // A revoked credential is rejected, whatever else holds.
    let revoked = answer("openid4vp/response-status-revoked.txt");
    let mut third = Transaction::from_json(&stored).unwrap();
    let report = verifier.verify_response_blocking(&mut third, &revoked, &policy, &supplied).unwrap();
    assert_eq!((report.verdict, report.code), (Verdict::Rejected, ReasonCode::ResponseCredentialRejected));
    assert_eq!(status_check(&report), ("failed".into(), "STATUS_REVOKED".into()));

    // The asynchronous call fetches the list itself, once, by the URL in the credential.
    struct Lists(Mutex<Vec<String>>);
    impl ResourceResolver for Lists {
        fn fetch<'a>(&'a self, url: &'a str) -> ResolveFuture<'a> {
            self.0.lock().unwrap().push(url.to_string());
            Box::pin(async move {
                if url == STATUS_LIST {
                    Ok(fixture("status/list-1.jwt"))
                } else {
                    Err(ResolveError("not a fixture".into()))
                }
            })
        }
    }
    let lists = Arc::new(Lists(Mutex::new(Vec::new())));
    let fetching = |now: i64, trusting: bool| {
        let builder = Verifier::builder().fixed_time(now).request_signer(signer()).resolver(lists.clone());
        if trusting { builder.trust_store(trust()) } else { builder }.build().unwrap()
    };
    let run = |verifier: &Verifier, transaction: &mut Transaction, body: &ResponseInput| {
        let future = verifier.verify_response(transaction, body.clone(), &policy, VerifyContext::default());
        match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(report) => report.unwrap(),
            Poll::Pending => panic!("the resolver of this test never suspends"),
        }
    };
    let fetched = || lists.0.lock().unwrap().len();

    // Responses that are read (this transaction can decrypt them) and then
    // turned down for another reason: no list is fetched for any of them.
    let sealed = |state: &str| {
        let presented = presentation_of("openid4vp/response-status.txt", &transaction, NOW);
        ResponseInput::Form(encrypt(&transaction, &json!({"vp_token": {"student_0": [presented]}, "state": state})))
    };
    let mut fresh = Transaction::from_json(&stored).unwrap();
    // The state of another session: not this transaction's response, which stays open.
    let report = run(&fetching(NOW, true), &mut fresh, &sealed("another-state"));
    assert_eq!((report.verdict, report.code), (Verdict::Rejected, ReasonCode::ResponseStateMismatch));
    assert!(!fresh.is_used() && report.credentials.is_empty());
    // After the deadline.
    let report = run(&fetching(NOW + 300 + 61, true), &mut fresh.clone(), &body);
    assert_eq!((report.verdict, report.code), (Verdict::Rejected, ReasonCode::TransactionExpired));
    // In the clear, where encryption was asked for.
    let presented = presentation_of("openid4vp/response-status.txt", &transaction, NOW);
    let clear =
        ResponseInput::Json(json!({"vp_token": {"student_0": [presented]}, "state": transaction.state()}).to_string());
    let report = run(&fetching(NOW, true), &mut fresh.clone(), &clear);
    assert_eq!((report.verdict, report.code), (Verdict::Rejected, ReasonCode::ResponseNotEncrypted));
    // From an issuer this verifier does not trust: the URL in its credential is not followed.
    let report = run(&fetching(NOW, false), &mut fresh.clone(), &body);
    // The credential was read and judged; it is the trust in its issuer that is missing.
    assert_eq!((report.verdict, report.code), (Verdict::Incomplete, ReasonCode::ResponseCredentialIncomplete));
    assert_eq!(report.credentials.len(), 1);
    let judged = report.to_json().to_string();
    assert!(judged.contains("TRUST_STORE_REQUIRED") && judged.contains("STATUS_REQUIRES_TRUSTED_ISSUER"), "{judged}");
    assert_eq!(fetched(), 0, "{:?}", lists.0.lock().unwrap());
    for (verifier, input) in [
        (fetching(NOW, true), sealed("another-state")),
        (fetching(NOW + 300 + 61, true), body.clone()),
        (fetching(NOW, true), clear),
        (fetching(NOW, false), body.clone()),
    ] {
        assert!(verifier.response_required_resources(&fresh, &input, &nothing).is_empty());
    }

    let report = run(&fetching(NOW, true), &mut fresh, &body);
    assert_eq!((report.verdict, status_check(&report).1.as_str()), (Verdict::Accepted, "STATUS_VALID"));
    assert_eq!(*lists.0.lock().unwrap(), [STATUS_LIST]);
    // A replay is turned down before anything is fetched.
    assert_eq!(run(&fetching(NOW, true), &mut fresh, &body).code, ReasonCode::TransactionAlreadyUsed);
    assert_eq!(fetched(), 1);
}

/// `request_uri_method=post`, from the URL to the verdict: the wallet posts
/// its nonce, reads everything it needs from the signed request object, and
/// answers with an encrypted response.
#[test]
fn request_fetched_with_post_end_to_end() {
    let verifier = verifier();
    let policy = Policy::student_eligibility();
    let request = PresentationRequest { request_uri_post: true, ..haip_request() };
    let transaction = verifier.start_presentation(&policy, request).unwrap();
    let url = transaction.request_url("haip-vp://");
    assert!(url.contains("request_uri=https%3A%2F%2Fverifier.example.org%2Frequest%2F1"), "{url}");
    // The URL says what the verifier takes, so that the wallet can choose what to post (5.1).
    let query: Vec<(String, String)> = url
        .strip_prefix("haip-vp://?")
        .unwrap()
        .split('&')
        .map(|pair| pair.split_once('=').unwrap())
        .map(|(name, value)| (name.to_string(), wallet::percent_decode(value)))
        .collect();
    let names: Vec<&str> = query.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["client_id", "request_uri", "request_uri_method", "client_metadata"]);
    assert_eq!((query[0].1.as_str(), query[2].1.as_str()), (transaction.client_id(), "post"));
    let hint: Value = serde_json::from_str(&query[3].1).unwrap();
    let mut expected = transaction.request_parameters()["client_metadata"].clone();
    assert!(expected.as_object_mut().unwrap().remove("jwks").is_some());
    assert_eq!(hint, expected);
    assert!(hint["vp_formats_supported"].get("dc+sd-jwt").is_some() && hint.get("jwks").is_none());
    assert!(url.len() < 700, "{} characters: still fits a QR code", url.len());

    // The host stores the transaction and serves the request from what it stored.
    let stored = transaction.to_json_string();
    let loaded = Transaction::from_json(&stored).unwrap();
    assert_eq!(loaded, transaction);
    let posted = "wallet_metadata=%7B%22vp_formats_supported%22%3A%7B%7D%7D&wallet_nonce=qPmxiNFCR3QTm19POc8u";
    let claims = request_claims(&verifier.request_object(&loaded, Some(posted)).unwrap());
    assert_eq!(claims["wallet_nonce"], "qPmxiNFCR3QTm19POc8u");
    // Each POST gets the nonce it sent, and the request is otherwise the same.
    let again = request_claims(&verifier.request_object(&loaded, Some("wallet_nonce=second")).unwrap());
    assert_eq!(again["wallet_nonce"], "second");
    for name in ["client_id", "nonce", "state", "response_uri", "dcql_query", "client_metadata"] {
        assert_eq!(claims[name], again[name], "{name}");
    }

    // The wallet works from the request object alone.
    assert_eq!(claims["client_id"], text("keys/verifier-client-id.txt").trim());
    assert_eq!((&claims["response_type"], &claims["response_mode"]), (&json!("vp_token"), &json!("direct_post.jwt")));
    assert_eq!(claims["response_uri"], RESPONSE_URI);
    assert_eq!(claims["nonce"], transaction.nonce());
    assert_eq!(claims["state"].as_str(), transaction.state());
    assert_eq!(claims["client_metadata"], transaction.request_parameters()["client_metadata"]);
    assert_eq!(claims["dcql_query"]["credentials"][0]["id"], "student_0");
    // From here on the wallet has the request object and nothing else.
    let body = ResponseInput::Form(answer_request("openid4vp/response-sdjwt.txt", &claims, NOW));

    let mut answered = Transaction::from_json(&stored).unwrap();
    let report = verifier.verify_response_blocking(&mut answered, &body, &policy, &VerifyContext::default()).unwrap();
    assert_eq!(
        (report.verdict, report.code),
        (Verdict::Accepted, ReasonCode::ResponseSatisfiesRequest),
        "{:?}",
        report.detail
    );
    // Once answered, the request is not served again, by POST or by GET.
    assert!(verifier.request_object(&answered, Some(posted)).is_err());
    assert!(verifier.request_object(&answered, None).is_err());
    // What is stored afterwards still says how the request was fetched.
    let spent = Transaction::from_json(&answered.to_json_string()).unwrap();
    assert!(spent.is_used() && spent.request_url("haip-vp://").contains("&request_uri_method=post&"));
}
