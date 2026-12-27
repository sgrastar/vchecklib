//! A minimal OpenID4VP relay for trying vchecklib against a real wallet:
//! it shows a request, serves the request object, receives the wallet's
//! response and shows the verification report.
//!
//!     cargo run -p vchecklib --example relay_server -- \
//!         --public-url https://<your-tunnel-host> \
//!         --policy student.eligibility --local-trust trust.json \
//!         --signing-key verifier-key.pem --certificate verifier-chain.pem
//!
//! It listens on plain HTTP (127.0.0.1:8080); put an HTTPS tunnel or
//! reverse proxy in front. See docs/guides/wallet-testing.md.
//!
//! This is a test tool, not a production verifier: sessions live in memory,
//! anyone who reaches it can start a request, and nothing authenticates the
//! person reading a result beyond an unguessable URL.

mod app;
mod http;

use app::{App, Config};
use http::Response;
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use vchecklib::{DcqlQuery, KnownKey, Policy, RequestSigner, SystemClock, TrustStore, Verifier};

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 32;
const MAX_STATUS_LIST_BYTES: usize = 1024 * 1024;
/// How long after its deadline a response is still taken; the SDK's default, made explicit.
const CLOCK_SKEW_SECS: u32 = 60;
const USAGE: &str = "usage: relay_server --public-url https://HOST --policy NAME (--local-trust FILE | --trust-pack FILE --pack-key FILE)...
  --public-url URL          the HTTPS origin wallets reach this server at
  --listen ADDR             default 127.0.0.1:8080
  --policy NAME             student.eligibility, student.person or student.institution
  --institution ID          the issuer registration for student.institution
  --allow-static            accept a credential without a holder proof
  --local-trust FILE        unsigned trust data (repeatable)
  --trust-pack FILE         a signed trust pack (repeatable), with --pack-key FILE
  --signing-key FILE        PKCS#8 PEM key that signs requests, with
  --certificate FILE        its certificate chain as PEM, leaf first, without the root
  --client-id ID            default: x509_hash of the certificate, or redirect_uri without a signer
  --request-uri-post        let the wallet fetch the request with POST (wallet_nonce)
  --dcql FILE               a DCQL query of your own instead of the policy's
  --no-encryption           ask for direct_post instead of direct_post.jwt
  --no-trusted-authorities  do not name certificate authorities in the policy's query (not with --dcql)
  --endpoint URL            start of the request link; default openid4vp://
  --lifetime SECONDS        how long the wallet may take; default 300
  --fetch-status            fetch status lists with curl (HTTPS only)
  --dump DIR                write each transaction, raw response and fetched
                            status list to DIR";

fn main() {
    if let Err(message) = run() {
        eprintln!("{message}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let mut listen = "127.0.0.1:8080".to_string();
    let (mut public_url, mut policy, mut institution) = (None, None, None);
    let (mut signing_key, mut certificate, mut client_id, mut dcql, mut dump) = (None, None, None, None, None);
    let (mut local_trust, mut trust_packs, mut pack_keys) = (Vec::new(), Vec::new(), Vec::new());
    let (mut allow_static, mut post, mut no_encryption) = (false, false, false);
    let (mut no_authorities, mut fetch_status) = (false, false);
    let mut endpoint = "openid4vp://".to_string();
    let mut lifetime = None;
    while let Some(flag) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{flag} requires a value"));
        match flag.as_str() {
            "--public-url" => public_url = Some(value()?),
            "--listen" => listen = value()?,
            "--policy" => policy = Some(value()?),
            "--institution" => institution = Some(value()?),
            "--local-trust" => local_trust.push(value()?),
            "--trust-pack" => trust_packs.push(value()?),
            "--pack-key" => pack_keys.push(value()?),
            "--signing-key" => signing_key = Some(value()?),
            "--certificate" => certificate = Some(value()?),
            "--client-id" => client_id = Some(value()?),
            "--dcql" => dcql = Some(value()?),
            "--endpoint" => endpoint = value()?,
            "--dump" => dump = Some(std::path::PathBuf::from(value()?)),
            "--lifetime" => lifetime = Some(value()?.parse().map_err(|_| "--lifetime: not a number of seconds")?),
            "--allow-static" => allow_static = true,
            "--request-uri-post" => post = true,
            "--no-encryption" => no_encryption = true,
            "--no-trusted-authorities" => no_authorities = true,
            "--fetch-status" => fetch_status = true,
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
    }
    let read = |path: &String| std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"));

    let public_url = public_url.ok_or(format!("--public-url is required\n{USAGE}"))?;
    let public_url = public_url.trim_end_matches('/').to_string();
    if !public_url.starts_with("https://") {
        return Err("--public-url must be an https:// origin: wallets do not post to anything else".to_string());
    }
    let policy = match (policy.as_deref(), institution) {
        (Some("student.eligibility"), None) => Policy::student_eligibility(),
        (Some("student.person"), None) => Policy::student_person(),
        (Some("student.institution"), Some(id)) => Policy::student_institution(&id),
        (Some("student.institution"), None) => return Err("student.institution requires --institution".to_string()),
        (Some(_), Some(_)) => return Err("--institution only applies to student.institution".to_string()),
        (Some(other), None) => return Err(format!("unknown policy \"{other}\"")),
        (None, _) => return Err(format!("--policy is required\n{USAGE}")),
    };
    let policy = if allow_static { policy.allow_static_credential() } else { policy };

    // Whom to trust: without a trust pack no issuer is trusted and every
    // response is `incomplete`.
    if local_trust.is_empty() && trust_packs.is_empty() {
        return Err("give --local-trust or --trust-pack: without one no issuer is trusted".to_string());
    }
    let mut keys = Vec::new();
    for path in &pack_keys {
        keys.extend(KnownKey::from_jwk_or_set_json(&read(path)?).map_err(|e| format!("{path}: {e}"))?);
    }
    let mut trust = TrustStore::new();
    for path in &trust_packs {
        let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        trust.merge(vchecklib::load_trust_pack(&bytes, &keys, None).map_err(|e| format!("{path}: {e}"))?);
    }
    for path in &local_trust {
        trust.merge(TrustStore::from_local_json(&read(path)?).map_err(|e| format!("{path}: {e}"))?);
    }

    let mut builder = Verifier::builder().trust_store(trust).clock_skew_secs(CLOCK_SKEW_SECS);
    let signed = match (&signing_key, &certificate) {
        (Some(key), Some(chain)) => {
            let signer =
                RequestSigner::from_pem(&read(key)?, &read(chain)?).map_err(|e| format!("{key}, {chain}: {e}"))?;
            builder = builder.request_signer(signer);
            true
        }
        (None, None) => false,
        _ => return Err("--signing-key and --certificate go together".to_string()),
    };
    if post && !signed {
        return Err("--request-uri-post needs a signed request: give --signing-key and --certificate".to_string());
    }
    let verifier = builder.build().map_err(|e| e.to_string())?;
    let query = match &dcql {
        Some(path) => Some(DcqlQuery::parse(&read(path)?).map_err(|e| format!("{path}: {e}"))?),
        None => None,
    };
    if let Some(directory) = &dump {
        std::fs::create_dir_all(directory).map_err(|e| format!("{}: {e}", directory.display()))?;
    }

    let config = Config {
        public_url: public_url.clone(),
        endpoint,
        signed,
        client_id,
        query,
        encrypt_response: !no_encryption,
        trusted_authorities: !no_authorities,
        request_uri_post: post,
        lifetime_secs: lifetime,
        clock_skew_secs: i64::from(CLOCK_SKEW_SECS),
        dump,
        fetch: fetch_status.then_some(fetch_with_curl as app::Fetch),
        qr: qr_with_qrencode,
    };
    let app = Arc::new(Mutex::new(App::new(verifier, policy, Arc::new(SystemClock), config)));

    let listener = TcpListener::bind(&listen).map_err(|e| format!("{listen}: {e}"))?;
    println!("listening on http://{listen}, reached by wallets as {public_url}");
    println!("open {public_url}/ in a browser to start a request");
    let connections = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            connections.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (app, connections) = (Arc::clone(&app), Arc::clone(&connections));
        std::thread::spawn(move || {
            serve(stream, &app);
            connections.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

/// One request per connection. The lock is held for the whole of `handle`,
/// so two responses to one transaction are evaluated one after the other.
fn serve(mut stream: TcpStream, app: &Mutex<App>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let response = match http::read_request(&mut stream, MAX_BODY_BYTES) {
        Ok(request) => {
            // Paths hold the identifiers of sessions: this log is for the
            // terminal of whoever runs the test, not for a log collector.
            // The path of a session page opens its result, so it is not printed.
            let path = if request.path.starts_with("/session/") { "/session/..." } else { request.path.as_str() };
            println!("{} {path} ({} bytes) [{}]", request.method, request.body.len(), request.user_agent);
            let response = match app.lock() {
                Ok(mut app) => app.handle(&request),
                Err(_) => Response::text(500, "an earlier request failed; restart the server"),
            };
            println!("  -> {}", response.status);
            response
        }
        Err(status) => {
            // 400 and 408 are mostly spare connections of browsers; the rest
            // says something about the client.
            match status {
                411 => println!("refused a request with a chunked body (411)"),
                413 => println!("refused a request with a body over {MAX_BODY_BYTES} bytes (413)"),
                431 => println!("refused a request with too large a header (431)"),
                _ => {}
            }
            Response::text(status, "bad request")
        }
    };
    let _ = http::write_response(&mut stream, &response);
}

/// Fetch a status list. The URL comes from a credential of an issuer the
/// trust store registers; even so only HTTPS is fetched, no redirect is
/// followed, the transfer may take ten seconds and a megabyte (an old curl
/// enforces the size only after the fact). This does not stop a trusted
/// issuer from naming a host inside your network: run the test where that
/// does not matter, and use a real HTTP client with an allow-list in production.
fn fetch_with_curl(url: &str) -> Option<Vec<u8>> {
    if !url.starts_with("https://") {
        return None;
    }
    let output = Command::new("curl")
        // `--disable` first: no configuration file of the user changes this.
        .args(["--disable", "--silent", "--fail", "--globoff", "--proto", "=https", "--max-redirs", "0"])
        .args(["--max-time", "10", "--max-filesize", "1048576", "--"])
        .arg(url)
        .output()
        .ok()?;
    // curl before 8.4 does not stop a download whose size was not announced.
    (output.status.success() && output.stdout.len() <= MAX_STATUS_LIST_BYTES).then_some(output.stdout)
}

/// The request link as an inline SVG, when `qrencode` is installed.
fn qr_with_qrencode(url: &str) -> Option<String> {
    let output = Command::new("qrencode").args(["-t", "SVG", "-o", "-", "--"]).arg(url).output().ok()?;
    let svg = String::from_utf8(output.stdout).ok().filter(|_| output.status.success())?;
    // Without the XML declaration and doctype, which do not belong inside HTML.
    svg.find("<svg").map(|at| svg[at..].to_string())
}
