//! The relay itself: what a verifier's backend does between showing a
//! request and reading the verdict. No sockets here; `main.rs` feeds it
//! requests one at a time, which is what makes "load, verify, store" atomic.

use crate::http::{Request, Response};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use vchecklib::{
    time, Clock, DcqlQuery, Policy, PresentationRequest, Resource, ResponseInput, Transaction, Verifier, VerifyContext,
};

/// Sessions kept in memory at once; expired ones are dropped first.
const MAX_SESSIONS: usize = 64;
/// How long a session page stays readable after the request's deadline.
const KEEP_AFTER_DEADLINE_SECS: i64 = 3600;
/// Responses per session whose report is shown and whose body is dumped.
const MAX_RESPONSES_KEPT: usize = 5;

/// Fetches the resource at a URL, or fails.
pub type Fetch = fn(&str) -> Option<Vec<u8>>;

pub struct Config {
    /// The HTTPS origin wallets reach this server at, without a trailing slash.
    pub public_url: String,
    /// The scheme or URL the request link starts with.
    pub endpoint: String,
    /// Whether a request signer is configured: signed request, fetched by the wallet.
    pub signed: bool,
    pub client_id: Option<String>,
    pub query: Option<DcqlQuery>,
    pub encrypt_response: bool,
    pub trusted_authorities: bool,
    pub request_uri_post: bool,
    pub lifetime_secs: Option<u32>,
    /// Where to write each transaction and raw response, for replaying with the CLI.
    pub dump: Option<PathBuf>,
    /// The clock skew the verifier was built with.
    pub clock_skew_secs: i64,
    /// Fetches a status list; `None` leaves status checks `unknown`.
    pub fetch: Option<Fetch>,
    /// Renders a URL as an SVG QR code, if a tool for it is installed.
    pub qr: fn(&str) -> Option<String>,
}

struct Session {
    /// Names the session to the browser that started it. The wallet never
    /// sees it, so it cannot read the result.
    page: String,
    transaction: Transaction,
    /// Reports by the number of the response they belong to.
    reports: Vec<(usize, String)>,
    responses: usize,
}

pub struct App {
    verifier: Verifier,
    policy: Policy,
    clock: Arc<dyn Clock>,
    config: Config,
    /// By the identifier in the request and response URIs.
    sessions: HashMap<String, Session>,
}

impl App {
    pub fn new(verifier: Verifier, policy: Policy, clock: Arc<dyn Clock>, config: Config) -> Self {
        Self { verifier, policy, clock, config, sessions: HashMap::new() }
    }

    /// Replace the clock; tests move time with it.
    #[allow(dead_code)]
    pub fn set_clock(&mut self, clock: Arc<dyn Clock>) {
        self.clock = clock;
    }

    pub fn handle(&mut self, request: &Request) -> Response {
        // Forget old sessions on every request, not only when one starts.
        let now = self.clock.now_unix();
        self.sessions.retain(|_, s| now < s.transaction.expires_at() + KEEP_AFTER_DEADLINE_SECS);
        let segments: Vec<&str> = request.path.trim_start_matches('/').split('/').collect();
        match (request.method.as_str(), segments.as_slice()) {
            ("GET", [""]) => Response::html(home_page()),
            ("POST", ["start"]) => self.start(),
            ("GET", ["session", page]) => self.session_page(page),
            ("GET" | "POST", ["request", id]) => self.request_object(id, request),
            ("POST", ["response", id]) => self.response(id, request),
            (_, [""] | ["start"] | ["session", _] | ["request", _] | ["response", _]) => {
                Response::text(405, "method not allowed")
            }
            _ => Response::text(404, "not found"),
        }
    }

    /// Start a transaction and send the browser to its page.
    fn start(&mut self) -> Response {
        if self.sessions.len() >= MAX_SESSIONS {
            return Response::text(503, "too many open sessions; wait for some to expire");
        }
        let (Some(id), Some(page)) = (vchecklib_crypto::random_token(16), vchecklib_crypto::random_token(16)) else {
            return Response::text(500, "the system random number generator failed");
        };
        // Every transaction has URIs of its own: an encrypted response is
        // matched to its transaction by where it arrives, and whoever fetches
        // a request object learns its nonce.
        let base = &self.config.public_url;
        let started = self.verifier.start_presentation(
            &self.policy,
            PresentationRequest {
                response_uri: format!("{base}/response/{id}"),
                request_uri: self.config.signed.then(|| format!("{base}/request/{id}")),
                client_id: self.config.client_id.clone(),
                encrypt_response: Some(self.config.encrypt_response),
                request_uri_post: self.config.signed && self.config.request_uri_post,
                query: self.config.query.clone(),
                trusted_authorities: Some(self.config.trusted_authorities),
                lifetime_secs: self.config.lifetime_secs,
                ..Default::default()
            },
        );
        let transaction = match started {
            Ok(transaction) => transaction,
            Err(e) => return Response::text(500, &format!("the request could not be started: {e}")),
        };
        println!("  started   {id}: client_id {}", transaction.client_id());
        println!("            dcql_query {}", transaction.query().to_json());
        if let Some(directory) = &self.config.dump {
            let path = directory.join(format!("{id}.transaction.json"));
            report_dump(&path, write_private(&path, transaction.to_json_string().as_bytes()));
        }
        let location = format!("/session/{page}");
        self.sessions.insert(id, Session { page, transaction, reports: Vec::new(), responses: 0 });
        Response::see_other(location)
    }

    /// The signed request object, made again on every fetch.
    fn request_object(&mut self, id: &str, request: &Request) -> Response {
        let Some(session) = self.sessions.get(id) else { return Response::text(404, "no such request") };
        if session.transaction.request_uri().is_none() {
            return Response::text(404, "this request is not fetched: its parameters are in the URL");
        }
        let posted = match request.method.as_str() {
            "POST" if !self.config.request_uri_post => return Response::text(405, "fetch this request with GET"),
            "POST" => match std::str::from_utf8(&request.body) {
                Ok(body) => Some(body),
                Err(_) => return Response::text(400, "the body is not UTF-8 text"),
            },
            _ => None,
        };
        match self.verifier.request_object(&session.transaction, posted) {
            Ok(object) => Response::new(200, "application/oauth-authz-req+jwt", object),
            Err(e) => {
                println!("  request   {id}: not served: {e}");
                Response::text(400, &e.to_string())
            }
        }
    }

    /// The wallet's response: verify it, keep the report for the session page.
    fn response(&mut self, id: &str, request: &Request) -> Response {
        let Some(session) = self.sessions.get_mut(id) else { return Response::text(404, "no such request") };
        let Ok(body) = String::from_utf8(request.body.clone()) else {
            return Response::text(400, "the body is not UTF-8 text");
        };
        session.responses += 1;
        // Only the first few are kept, on disk as on the page: the response
        // URI is all it takes to post here.
        let kept = session.responses <= MAX_RESPONSES_KEPT;
        if let (Some(directory), true) = (&self.config.dump, kept) {
            let path = directory.join(format!("{id}.response-{}.txt", session.responses));
            report_dump(&path, write_private(&path, body.as_bytes()));
        }
        let input = if request.content_type.starts_with("application/json") || body.trim_start().starts_with('{') {
            ResponseInput::Json(body)
        } else {
            ResponseInput::Form(body)
        };
        // `human_check_confirmed` stays false: nobody compared a face here,
        // so `student.person` ends as `incomplete`, `HUMAN_CHECK_REQUIRED`.
        let mut context = VerifyContext::default();
        // Status lists are named only for credentials of a trusted issuer,
        // and only while the transaction can still be answered.
        let needed = self.verifier.response_required_resources(&session.transaction, &input, &context);
        for url in needed {
            match self.config.fetch.and_then(|fetch| fetch(&url)) {
                Some(bytes) => {
                    context.resources.push(Resource { url, bytes, fetched_at: self.clock.now_unix() });
                }
                // Not the whole URL: it may identify the holder.
                None => println!("  response  {id}: status list not fetched from {}", host_of(&url)),
            }
        }
        let was_used = session.transaction.is_used();
        // The transaction lives in `self.sessions`, so its used state is
        // stored by the same call that verifies: a database-backed verifier
        // must write it back here, before acting on the verdict.
        let report =
            match self.verifier.verify_response_blocking(&mut session.transaction, &input, &self.policy, &context) {
                Ok(report) => report,
                Err(e) => return Response::text(500, &e.to_string()),
            };
        // What was fetched is part of what was verified: a status list
        // downloaded later is another list, and may be dated after the
        // response. Written after verifying, so that a slow disk cannot
        // carry the response past a deadline.
        if let (Some(directory), true) = (&self.config.dump, kept) {
            dump_resources(directory, &format!("{id}.response-{}", session.responses), &context.resources);
        }
        println!("  response  {id}: {} {}", report.verdict.as_str(), report.code.as_str());
        if let Some(detail) = &report.detail {
            println!("            {detail}");
        }
        for credential in &report.credentials {
            println!(
                "            {} #{}: query {} {}, credential {}",
                credential.query_id,
                credential.index,
                credential.query_state.as_str(),
                credential.query_code.as_str(),
                credential.report.verdict.as_str()
            );
        }
        // The report of the response that answered the request is always kept.
        let answered = session.transaction.is_used() && !was_used;
        if kept || answered {
            let report = serde_json::to_string_pretty(&report.to_json()).unwrap_or_default();
            session.reports.push((session.responses, report));
        }
        // The answer to the wallet says only whether the response was taken
        // for this request, never the verdict.
        if answered {
            Response::new(200, "application/json", "{}")
        } else {
            Response::new(400, "application/json", r#"{"error":"invalid_request"}"#)
        }
    }

    fn session_page(&self, page: &str) -> Response {
        let Some(session) = self.sessions.values().find(|s| s.page == page) else {
            return Response::text(404, "no such session");
        };
        let transaction = &session.transaction;
        let url = transaction.request_url(&self.config.endpoint);
        // A response that did not belong to the request (it could not be
        // decrypted, its state differs) leaves the request open.
        // The wallet can fetch the request until the deadline; a response
        // is still taken within the verifier's clock skew after it.
        let waiting =
            !transaction.is_used() && self.clock.now_unix() <= transaction.expires_at() + self.config.clock_skew_secs;
        let mut html = page_head(waiting);
        let state = match (waiting, transaction.is_used()) {
            (true, _) => "Waiting for the wallet",
            (false, true) => "The wallet answered",
            (false, false) => "No response was taken before the deadline",
        };
        html.push_str(&format!("<h1>{state}</h1>\n"));
        for (number, report) in &session.reports {
            let verdict = serde_json::from_str::<serde_json::Value>(report)
                .ok()
                .and_then(|r| Some(format!("{} ({})", r["verdict"].as_str()?, r["code"].as_str()?)))
                .unwrap_or_default();
            html.push_str(&format!(
                "<h2>Response {}: {}</h2>\n<pre>{}</pre>\n",
                number,
                escape(&verdict),
                escape(report)
            ));
        }
        if waiting {
            html.push_str(&format!(
                "<p><a class=\"open\" href=\"{}\">Open in a wallet on this device</a></p>\n",
                escape(&url)
            ));
            match (self.config.qr)(&url) {
                Some(svg) => html.push_str(&format!("<div class=\"qr\">{svg}</div>\n")),
                None => html.push_str(
                    "<p>To scan from another device, turn the link below into a QR code on this machine \
                     (<code>qrencode -t ANSIUTF8 'URL'</code>); install <code>qrencode</code> to see it here.</p>\n",
                ),
            }
            html.push_str(&format!("<p><textarea readonly rows=\"5\">{}</textarea></p>\n", escape(&url)));
        }
        html.push_str(&format!(
            "<table>\n<tr><th>client_id</th><td>{}</td></tr>\n<tr><th>request</th><td>{}</td></tr>\n\
             <tr><th>response</th><td>{}</td></tr>\n<tr><th>request served until</th><td>{}</td></tr>\n\
             <tr><th>response taken until</th><td>{}</td></tr>\n\
             <tr><th>responses received</th><td>{}</td></tr>\n</table>\n\
             <form method=\"post\" action=\"/start\"><button>Start another request</button></form>\n</body></html>\n",
            escape(transaction.client_id()),
            if transaction.request_uri().is_some() {
                "signed, fetched from the request URI"
            } else {
                "unsigned, in the URL"
            },
            if transaction.is_response_encrypted() {
                "encrypted (direct_post.jwt)"
            } else {
                "not encrypted (direct_post)"
            },
            time::format_rfc3339(transaction.expires_at()),
            time::format_rfc3339(transaction.expires_at() + self.config.clock_skew_secs),
            session.responses,
        ));
        Response::html(html)
    }
}

fn page_head(refresh: bool) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n{}\
         <title>vchecklib relay</title>\n<style>\n\
         body {{ font: 16px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 46rem; padding: 0 1rem; }}\n\
         pre {{ background: #f4f4f4; padding: 1rem; overflow-x: auto; font-size: 13px; }}\n\
         textarea {{ width: 100%; font: 13px monospace; }}\n\
         th {{ text-align: left; padding-right: 1rem; vertical-align: top; }} td {{ word-break: break-all; }}\n\
         .open, button {{ display: inline-block; padding: .6rem 1rem; font-size: 1rem; }}\n\
         .qr svg {{ width: 18rem; height: 18rem; }}\n</style></head><body>\n",
        if refresh { "<meta http-equiv=\"refresh\" content=\"3\">\n" } else { "" }
    )
}

fn home_page() -> String {
    format!(
        "{}<h1>vchecklib relay</h1>\n<p>A test verifier: it asks a wallet for a presentation and shows the \
         verification report. For test credentials only.</p>\n\
         <form method=\"post\" action=\"/start\"><button>Start a request</button></form>\n</body></html>\n",
        page_head(false)
    )
}

/// The scheme and host of a URL, for logs.
fn host_of(url: &str) -> &str {
    let end = url.find("://").map_or(0, |at| at + 3);
    &url[..url[end..].find(['/', '?', '#']).map_or(url.len(), |at| end + at)]
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Write a file only its owner can read: a dumped transaction holds the key
/// that decrypts the response, a response holds the presented claims, and
/// the URL of a status list may identify the holder.
fn write_private(path: &std::path::Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    // Half a file would pass for a capture.
    file.write_all(content).inspect_err(|_| {
        let _ = std::fs::remove_file(path);
    })
}

/// The status lists fetched for a response, and an index that says where
/// each came from and when: what `vchecklib response --resource` needs.
fn dump_resources(directory: &std::path::Path, name: &str, resources: &[Resource]) {
    if resources.is_empty() {
        return;
    }
    let mut index = Vec::new();
    for (number, resource) in resources.iter().enumerate() {
        let file = format!("{name}.resource-{}.bin", number + 1);
        let path = directory.join(&file);
        let written = write_private(&path, &resource.bytes);
        if written.is_ok() {
            index.push(serde_json::json!({"url": resource.url, "file": file, "fetchedAt": resource.fetched_at}));
        }
        report_dump(&path, written);
    }
    let path = directory.join(format!("{name}.resources.json"));
    let text = serde_json::to_string_pretty(&serde_json::Value::Array(index)).unwrap_or_default();
    report_dump(&path, write_private(&path, text.as_bytes()));
}

fn report_dump(path: &std::path::Path, result: std::io::Result<()>) {
    match result {
        Ok(()) => println!("  dumped    {}", path.display()),
        Err(e) => println!("  dump failed: {}: {e}", path.display()),
    }
}
