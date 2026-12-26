//! `vchecklib` command line tool. It contains no verification logic of its
//! own: everything goes through the public `vchecklib` crate.

use serde_json::Value;
use std::io::Read;
use std::process::ExitCode;
use vchecklib::{
    time, CheckState, CredentialInput, DcqlQuery, FormatHint, KnownKey, Policy, PresentationContext,
    PresentationRequest, RequestSigner, Resource, ResponseInput, Transaction, TrustAnchor, TrustStore, Verdict,
    VerificationReport, Verifier, VerifyContext,
};

const EXIT_OK: u8 = 0;
const EXIT_REJECTED: u8 = 1;
const EXIT_INCOMPLETE: u8 = 2;
const EXIT_UNSUPPORTED: u8 = 3;
const EXIT_ERROR: u8 = 4;

const USAGE: &str = "\
vchecklib - verifier-only inspection of digital credentials

USAGE:
    vchecklib inspect <FILE | -> [OPTIONS]
    vchecklib verify <FILE | -> --policy <ID> --trust-pack <FILE> --pack-key <FILE> [OPTIONS]
    vchecklib request --transaction <FILE> --response-uri <URL>
                      --policy <ID> --trust-pack <FILE> --pack-key <FILE> [OPTIONS]
    vchecklib response <FILE | -> --transaction <FILE>
                      --policy <ID> --trust-pack <FILE> --pack-key <FILE> [OPTIONS]
    vchecklib formats
    vchecklib --version | --help

OPTIONS (inspect):
    --json              Print the report as JSON (schemaVersion 1)
    --key <FILE>        Public JWK or JWK Set to verify with; repeatable.
                        A key given here is one you vouch for.
    --trust-root <FILE> Certificate (DER or PEM) you trust as the root of an
                        embedded x5c / x5chain, or as the signer; repeatable
    --format <NAME>     Skip detection: sd-jwt | jwt | w3c-json | mdoc
    --now <TIME>        Verify as of this time (RFC 3339 or Unix seconds)
    --offline           Accepted for clarity; inspect never uses the network
    --require-signature When nothing failed, exit with 2 unless the issuer
                        signature was verified with a key you vouch for: one
                        given with --key, or a certificate under --trust-root.
                        For a presentation: the signature of every credential
                        in it, and there must be at least one. Exit codes 1
                        and 3 are unaffected

OPTIONS (verify):
    --policy <ID>       student.eligibility | student.institution | student.person
    --trust-pack <FILE> Signed trust pack naming the issuers you trust; repeatable
    --pack-key <FILE>   Public JWK or JWK Set of the pack signer; repeatable.
                        Obtain it through a channel you trust. Every key is
                        accepted for every pack
    --min-pack-version <N>
                        Refuse a trust pack older than version N (rollback).
                        Only with a single --trust-pack
    --local-trust <FILE>
                        Unsigned trust data (same JSON as a pack payload) that
                        you registered yourself; repeatable
    --institution <ID>  With student.institution: the issuer id in the trust
                        pack the credential must come from
    --allow-static      Accept a credential without a holder proof bound to
                        this session (the presenter is then not verified)
    --resource <URL>=<FILE>
                        A status list you fetched from URL; repeatable. Without
                        --json, verify prints the URLs it still needs
    --resource-age <SECS>
                        How long ago the --resource files that follow this
                        option were fetched (default 0)
    --status-max-age <SECS>
                        Accept status lists fetched at most this long ago
                        (default 86400)
    --human-check-confirmed
                        With student.person: a person compared the disclosed
                        name or portrait with the presenter
    --json, --format, --now and the presentation options below also apply.
    --key and --trust-root do not: verify trusts only the trust pack.

  For a presentation you requested:
    --nonce <TEXT>      The nonce (challenge) you sent
    --audience <TEXT>   Your identifier as the holder addressed it (aud, domain)
    --max-age <SECS>    Reject holder proofs older than this
    --session-transcript <FILE>
                        CBOR SessionTranscript of the mdoc session; enables
                        verification of the device signature

OPTIONS (request): start an OpenID4VP presentation request
    --transaction <FILE>
                        Where to write the transaction (nonce, state, query,
                        and the private key that decrypts the response).
                        Must not exist yet. Keep it private; `response` needs it
    --response-uri <URL>
                        The HTTPS URL the wallet posts its response to
    --signing-key <FILE>, --certificate <FILE>
                        Sign the request, as HAIP wallets require: a PKCS#8
                        ECDSA P-256 private key (PEM) and its certificate
                        chain (PEM, leaf first, without the root). Needs
                        --request-uri
    --request-uri <URL> The HTTPS URL where you will serve the signed request
                        object; the printed request URL then only points there
    --request-object <FILE>
                        Where to write the signed request object. Serve it at
                        the request URI as application/oauth-authz-req+jwt.
                        Default: print it
    --client-id <ID>    Your Client Identifier with its prefix. Default:
                        x509_hash: and the hash of the certificate, or without
                        a signing key redirect_uri: and the response URI
    --no-encryption     Do not ask the wallet to encrypt its response
                        (direct_post instead of direct_post.jwt)
    --dcql <FILE>       DCQL query to send. Default: what the policy needs,
                        from the issuers of the trust pack
    --no-trusted-authorities
                        Do not name the certificate authorities of the trusted
                        issuers in the default query (trusted_authorities)
    --nonce <TEXT>, --state <TEXT>
                        Default: 24 random bytes each
    --lifetime <SECS>   How long the wallet may take to answer (default 300)
    --endpoint <URL>    Start of the request URL (default openid4vp://)
    The policy and trust options of verify, --json and --now also apply.

OPTIONS (response): verify what the wallet posted to the response URI
    <FILE | ->          The POST body (form-encoded), or the same parameters
                        as a JSON object. An encrypted response (the form
                        parameter `response`) is decrypted with the key in
                        the transaction
    --transaction <FILE>
                        The transaction written by `request`. It is marked as
                        used: the same response is rejected a second time
    The policy, trust, --resource and --human-check-confirmed options of
    verify, --json and --now also apply. Use the policy of the request.
    Nonce, audience and SessionTranscript come from the transaction.

EXIT CODES:
    0  inspect: nothing failed (this is not acceptance; read the checks)
       verify: accepted, every check the policy requires passed
    1  rejected: the input is malformed or a check failed (bad signature,
       tampered data, expired, invalid holder proof, wrong nonce, ...)
    2  inspect --require-signature: nothing failed, but an issuer signature
       was not verified with a key from --key or --trust-root
       verify: incomplete, nothing failed but something the policy requires
       could not be established (untrusted issuer, missing status list, ...)
    3  unsupported format, revision or algorithm
    4  usage or I/O error
    request exits with 0 or 4; response uses the codes of verify.

`inspect` reports what can be established offline. It does not decide whether
a credential should be accepted: issuer trust and status are never evaluated.
`verify` decides against a policy and a trust pack. Neither command uses the
network: fetch status lists yourself and pass them with --resource.";

struct InspectArgs {
    path: String,
    json: bool,
    keys: Vec<String>,
    trust_roots: Vec<String>,
    format: Option<FormatHint>,
    now: Option<i64>,
    nonce: Option<String>,
    audience: Option<String>,
    max_age: Option<u32>,
    session_transcript: Option<String>,
    require_signature: bool,
    verify: VerifyArgs,
}

#[derive(Default)]
struct VerifyArgs {
    policy: Option<String>,
    trust_packs: Vec<String>,
    pack_keys: Vec<String>,
    local_trust: Vec<String>,
    min_pack_version: Option<u64>,
    institution: Option<String>,
    allow_static: bool,
    /// URL, file, and how many seconds ago it was fetched.
    resources: Vec<(String, String, i64)>,
    resource_age: i64,
    status_max_age: Option<u32>,
    human_check_confirmed: bool,
    transaction: Option<String>,
    client_id: Option<String>,
    response_uri: Option<String>,
    dcql: Option<String>,
    state: Option<String>,
    lifetime: Option<u32>,
    endpoint: Option<String>,
    request_uri: Option<String>,
    signing_key: Option<String>,
    certificate: Option<String>,
    request_object: Option<String>,
    no_encryption: bool,
    no_trusted_authorities: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Command {
    Inspect,
    Verify,
    Request,
    Response,
}

fn parse_args(args: &[String], command: Command) -> Result<InspectArgs, String> {
    let mut parsed = InspectArgs {
        path: String::new(),
        json: false,
        keys: Vec::new(),
        trust_roots: Vec::new(),
        format: None,
        now: None,
        require_signature: false,
        nonce: None,
        audience: None,
        max_age: None,
        session_transcript: None,
        verify: VerifyArgs::default(),
    };
    // Options of the commands that decide against a trust pack.
    let verify = command != Command::Inspect;
    let request = command == Command::Request;
    let response = command == Command::Response;
    // Session values come from the transaction, never from the command line.
    let session = matches!(command, Command::Inspect | Command::Verify);
    let name = match command {
        Command::Inspect => "inspect",
        Command::Verify => "verify",
        Command::Request => "request",
        Command::Response => "response",
    };
    let mut path = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        // A value never looks like an option: `--nonce --require-signature`
        // is a missing value, not a nonce.
        let mut value = |name: &str| match iter.next() {
            Some(value) if !value.starts_with("--") => Ok(value.clone()),
            _ => Err(format!("{name} requires a value")),
        };
        match arg.as_str() {
            "--json" => parsed.json = true,
            "--offline" => {}
            "--key" if !verify => parsed.keys.push(value("--key")?),
            "--trust-root" if !verify => parsed.trust_roots.push(value("--trust-root")?),
            "--require-signature" if !verify => parsed.require_signature = true,
            "--policy" if verify => parsed.verify.policy = Some(value("--policy")?),
            "--trust-pack" if verify => parsed.verify.trust_packs.push(value("--trust-pack")?),
            "--pack-key" if verify => parsed.verify.pack_keys.push(value("--pack-key")?),
            "--local-trust" if verify => parsed.verify.local_trust.push(value("--local-trust")?),
            "--institution" if verify => parsed.verify.institution = Some(value("--institution")?),
            "--allow-static" if verify => parsed.verify.allow_static = true,
            "--transaction" if request || response => parsed.verify.transaction = Some(value("--transaction")?),
            "--client-id" if request => parsed.verify.client_id = Some(value("--client-id")?),
            "--response-uri" if request => parsed.verify.response_uri = Some(value("--response-uri")?),
            "--dcql" if request => parsed.verify.dcql = Some(value("--dcql")?),
            "--state" if request => parsed.verify.state = Some(value("--state")?),
            "--endpoint" if request => parsed.verify.endpoint = Some(value("--endpoint")?),
            "--request-uri" if request => parsed.verify.request_uri = Some(value("--request-uri")?),
            "--signing-key" if request => parsed.verify.signing_key = Some(value("--signing-key")?),
            "--certificate" if request => parsed.verify.certificate = Some(value("--certificate")?),
            "--request-object" if request => parsed.verify.request_object = Some(value("--request-object")?),
            "--no-encryption" if request => parsed.verify.no_encryption = true,
            "--no-trusted-authorities" if request => parsed.verify.no_trusted_authorities = true,
            "--lifetime" if request => {
                let text = value("--lifetime")?;
                parsed.verify.lifetime =
                    Some(text.parse().map_err(|_| format!("--lifetime: \"{text}\" is not a number of seconds"))?);
            }
            "--nonce" if request => parsed.nonce = Some(value("--nonce")?),
            "--human-check-confirmed" if verify && !request => parsed.verify.human_check_confirmed = true,
            "--min-pack-version" if verify => {
                let text = value("--min-pack-version")?;
                parsed.verify.min_pack_version =
                    Some(text.parse().map_err(|_| format!("--min-pack-version: \"{text}\" is not a version number"))?);
            }
            "--status-max-age" if verify => {
                let text = value("--status-max-age")?;
                parsed.verify.status_max_age =
                    Some(text.parse().map_err(|_| format!("--status-max-age: \"{text}\" is not a number of seconds"))?);
            }
            "--resource-age" if verify && !request => {
                let text = value("--resource-age")?;
                parsed.verify.resource_age = text
                    .parse::<u32>()
                    .map(i64::from)
                    .map_err(|_| format!("--resource-age: \"{text}\" is not a number of seconds"))?;
            }
            "--resource" if verify && !request => {
                let text = value("--resource")?;
                // The URL may contain "=" in its query; a file path given
                // here follows the last one.
                let (url, file) = text
                    .rsplit_once('=')
                    .filter(|(url, file)| !url.is_empty() && !file.is_empty())
                    .ok_or_else(|| format!("--resource: \"{text}\" is not of the form URL=FILE"))?;
                parsed.verify.resources.push((url.to_string(), file.to_string(), parsed.verify.resource_age));
            }
            "--nonce" if session => parsed.nonce = Some(value("--nonce")?),
            "--audience" if session => parsed.audience = Some(value("--audience")?),
            "--session-transcript" if session => parsed.session_transcript = Some(value("--session-transcript")?),
            "--max-age" if session => {
                let text = value("--max-age")?;
                parsed.max_age =
                    Some(text.parse().map_err(|_| format!("--max-age: \"{text}\" is not a number of seconds"))?);
            }
            "--format" if session => {
                parsed.format = Some(match value("--format")?.as_str() {
                    "sd-jwt" => FormatHint::SdJwt,
                    "jwt" => FormatHint::Jwt,
                    "w3c-json" => FormatHint::W3cJson,
                    "mdoc" => FormatHint::Mdoc,
                    other => return Err(format!("unknown format \"{other}\"")),
                })
            }
            "--now" => {
                let text = value("--now")?;
                parsed.now = Some(
                    text.parse::<i64>()
                        .ok()
                        .or_else(|| time::parse_rfc3339(&text))
                        .ok_or_else(|| format!("--now: \"{text}\" is neither Unix seconds nor RFC 3339"))?,
                );
            }
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            file if path.is_none() && !request => path = Some(file.to_string()),
            extra => return Err(format!("unexpected argument \"{extra}\"")),
        }
    }
    if !request {
        parsed.path = path.ok_or_else(|| format!("{name} requires a file path, or - for standard input"))?;
    }
    Ok(parsed)
}

/// Read a file, or standard input for `-`. No more than one byte past the
/// input limit is read: the core rejects anything larger anyway.
fn read_input(path: &str) -> Result<Vec<u8>, String> {
    let cap = vchecklib::Limits::default().max_input_bytes as u64 + 1;
    let mut buffer = Vec::new();
    if path == "-" {
        std::io::stdin().take(cap).read_to_end(&mut buffer).map_err(|e| format!("reading standard input: {e}"))?;
    } else {
        let file = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
        file.take(cap).read_to_end(&mut buffer).map_err(|e| format!("{path}: {e}"))?;
    }
    Ok(buffer)
}

/// Read a small text file, refusing one that is larger than `cap` bytes
/// before it is held in memory.
fn read_text(path: &str, cap: u64) -> Result<String, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut buffer = Vec::new();
    file.take(cap + 1).read_to_end(&mut buffer).map_err(|e| format!("{path}: {e}"))?;
    if buffer.len() as u64 > cap {
        return Err(format!("{path}: larger than {cap} bytes"));
    }
    String::from_utf8(buffer).map_err(|_| format!("{path}: not UTF-8 text"))
}

/// Replace a file with new content in one step: a crash leaves either the
/// old file or the new one, never half of it.
/// Options for a new file only its owner can read: a transaction holds the
/// nonce and the key that decrypts the response.
fn private_file() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

fn replace_file(path: &str, content: &str) -> Result<(), String> {
    use std::io::Write;
    let temporary = format!("{path}.tmp.{}", std::process::id());
    let write = || -> std::io::Result<()> {
        let mut file = private_file().open(&temporary)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&temporary);
        format!("{path}: {e}")
    })
}

const MAX_DCQL_FILE_BYTES: u64 = 64 * 1024;
const MAX_PEM_FILE_BYTES: u64 = 256 * 1024;
const MAX_TRANSACTION_FILE_BYTES: u64 = 256 * 1024;

fn mark(state: CheckState) -> &'static str {
    match state {
        CheckState::Passed => "ok ",
        CheckState::Failed => "FAIL",
        CheckState::Unknown => " ?  ",
        CheckState::NotApplicable => " -  ",
        CheckState::NotRun => " .  ",
    }
}

/// Keep terminal output readable and avoid dumping large binary claims.
fn display_value(value: &Value) -> String {
    if value.get("_type").and_then(Value::as_str) == Some("bytes") {
        return format!("<{} bytes>", value["length"]);
    }
    let text = value.to_string();
    if text.chars().count() > 120 {
        format!("{}...", text.chars().take(117).collect::<String>())
    } else {
        text
    }
}

fn print_report(report: &VerificationReport, indent: &str) {
    let headline = match report.verdict {
        Verdict::Inspected => "INSPECTED - contents shown; no acceptance decision was made",
        Verdict::Unsupported => "UNSUPPORTED",
        Verdict::Rejected if report.check(vchecklib::CheckId::Format).state == CheckState::Failed => {
            "REJECTED - the input could not be processed"
        }
        Verdict::Rejected => "REJECTED - at least one check failed; see below",
        Verdict::Incomplete => "INCOMPLETE - nothing failed, but the policy is not satisfied; see the checks marked ?",
        Verdict::Accepted => "ACCEPTED - every check the policy requires passed",
    };
    println!("{indent}{headline}");
    if report.policy_id != vchecklib::POLICY_INSPECT_GENERIC {
        println!("{indent}policy      {} (version {})", report.policy_id, report.policy_version);
    }
    if let Some(format) = &report.format {
        println!("{indent}format      {format} ({})", report.format_profile.as_deref().unwrap_or("-"));
    }
    if !report.credential_types.is_empty() {
        println!("{indent}type        {}", report.credential_types.join(", "));
    }
    if let Some(issuer) = &report.issuer {
        let name = issuer.display_name.as_ref().map(|n| format!(" \"{n}\" [{}]", issuer.name_source.as_str()));
        println!("{indent}issuer      {}{}", issuer.id.as_deref().unwrap_or("(not stated)"), name.unwrap_or_default());
    }
    if let Some(source) = report.signature.key_source {
        println!(
            "{indent}signed with {} key ({})",
            source.as_str(),
            report.signature.algorithm.as_deref().unwrap_or("?")
        );
    }
    let v = &report.validity;
    if v.not_before.is_some() || v.expires_at.is_some() {
        let show = |t: Option<i64>| t.map(time::format_rfc3339).unwrap_or_else(|| "-".to_string());
        println!("{indent}valid       {} .. {}", show(v.not_before), show(v.expires_at));
    }
    println!("{indent}checks");
    for check in &report.checks {
        println!("{indent}  [{}] {:<27} {}", mark(check.state), check.id.as_str(), check.code.as_str());
        if let Some(detail) = &check.detail {
            println!("{indent}         {detail}");
        }
    }
    if !report.attributes.is_empty() {
        println!("{indent}attributes");
        for attribute in &report.attributes {
            println!("{indent}  {} = {} (from {})", attribute.id, display_value(&attribute.value), attribute.claim);
        }
    }
    if !report.claims.is_empty() {
        println!("{indent}claims");
        for claim in &report.claims {
            println!("{indent}  [{}] {} = {}", claim.integrity.as_str(), claim.id, display_value(&claim.value));
        }
    }
    for (index, embedded) in report.embedded.iter().enumerate() {
        println!("{indent}embedded credential {}", index + 1);
        print_report(embedded, &format!("{indent}    "));
    }
}

fn inspect(args: &[String]) -> Result<u8, String> {
    let args = parse_args(args, Command::Inspect)?;
    let mut builder = Verifier::builder();
    for path in &args.keys {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let keys = KnownKey::from_jwk_or_set_json(&text).map_err(|e| format!("{path}: {e}"))?;
        builder = builder.known_keys(keys);
    }
    for path in &args.trust_roots {
        let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        builder = builder.trust_anchors(TrustAnchor::from_pem_or_der(&bytes).map_err(|e| format!("{path}: {e}"))?);
    }
    if let Some(now) = args.now {
        builder = builder.fixed_time(now);
    }
    let verifier = builder.build().map_err(|e| e.to_string())?;
    let presentation = presentation_context(&args)?;
    let input = CredentialInput::bytes(read_input(&args.path)?);
    let report =
        verifier.inspect_blocking_with(&input, args.format, presentation.as_ref()).map_err(|e| e.to_string())?;
    print(&report, args.json)?;
    if args.require_signature && report.verdict == Verdict::Inspected && !signatures_verified(&report) {
        eprintln!(
            "--require-signature: an issuer signature was not verified with a key from --key or --trust-root; \
             see the issuer_signature check and keySource"
        );
        return Ok(EXIT_INCOMPLETE);
    }
    Ok(exit_code(report.verdict))
}

fn print(report: &VerificationReport, json: bool) -> Result<(), String> {
    if json {
        let pretty = serde_json::to_string_pretty(&report.to_json()).map_err(|e| e.to_string())?;
        println!("{pretty}");
    } else {
        print_report(report, "");
    }
    Ok(())
}

fn exit_code(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Inspected | Verdict::Accepted => EXIT_OK,
        Verdict::Rejected => EXIT_REJECTED,
        Verdict::Incomplete => EXIT_INCOMPLETE,
        Verdict::Unsupported => EXIT_UNSUPPORTED,
    }
}

fn presentation_context(args: &InspectArgs) -> Result<Option<PresentationContext>, String> {
    let mut presentation = None;
    if args.nonce.is_some() || args.audience.is_some() || args.max_age.is_some() || args.session_transcript.is_some() {
        let mut context = PresentationContext::new();
        if let Some(nonce) = &args.nonce {
            context = context.nonce(nonce);
        }
        if let Some(audience) = &args.audience {
            context = context.audience(audience);
        }
        if let Some(max_age) = args.max_age {
            context = context.max_age_secs(max_age);
        }
        if let Some(path) = &args.session_transcript {
            let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
            context = context.session_transcript_cbor(&bytes).map_err(|e| format!("{path}: {e}"))?;
        }
        presentation = Some(context);
    }
    Ok(presentation)
}

/// The policy, and a verifier that trusts the given trust packs, as of the
/// time that is also returned.
fn policy_and_verifier(args: &InspectArgs, name: &str) -> Result<(Policy, Verifier, i64), String> {
    let v = &args.verify;
    let policy = match (v.policy.as_deref(), &v.institution) {
        (Some("student.eligibility"), None) => Policy::student_eligibility(),
        (Some("student.person"), None) => Policy::student_person(),
        (Some("student.institution"), Some(id)) => Policy::student_institution(id),
        (Some("student.institution"), None) => return Err("student.institution requires --institution".to_string()),
        (Some("student.eligibility" | "student.person"), Some(_)) => {
            return Err("--institution only applies to student.institution".to_string())
        }
        (Some(other), _) => return Err(format!("unknown policy \"{other}\"")),
        (None, _) => return Err(format!("{name} requires --policy")),
    };
    let policy = if v.allow_static { policy.allow_static_credential() } else { policy };
    let policy = match v.status_max_age {
        Some(seconds) => policy.status_max_age_secs(seconds),
        None => policy,
    };
    if v.trust_packs.is_empty() && v.local_trust.is_empty() {
        return Err(format!("{name} requires --trust-pack (or --local-trust): without one no issuer is trusted"));
    }
    if v.min_pack_version.is_some() && v.trust_packs.len() != 1 {
        return Err(
            "--min-pack-version applies to one --trust-pack; load packs with different versions separately".to_string()
        );
    }
    if !v.trust_packs.is_empty() && v.pack_keys.is_empty() {
        return Err("--trust-pack requires --pack-key, the key of the pack signer".to_string());
    }

    let mut pack_keys = Vec::new();
    for path in &v.pack_keys {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        pack_keys.extend(KnownKey::from_jwk_or_set_json(&text).map_err(|e| format!("{path}: {e}"))?);
    }
    let mut trust = TrustStore::new();
    for path in &v.trust_packs {
        let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        let pack =
            vchecklib::load_trust_pack(&bytes, &pack_keys, v.min_pack_version).map_err(|e| format!("{path}: {e}"))?;
        trust.merge(pack);
    }
    for path in &v.local_trust {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        trust.merge(TrustStore::from_local_json(&text).map_err(|e| format!("{path}: {e}"))?);
    }

    let mut builder = Verifier::builder().trust_store(trust);
    match (&v.signing_key, &v.certificate) {
        (Some(key), Some(certificate)) => {
            let key_pem = read_text(key, MAX_PEM_FILE_BYTES)?;
            let chain_pem = read_text(certificate, MAX_PEM_FILE_BYTES)?;
            let signer =
                RequestSigner::from_pem(&key_pem, &chain_pem).map_err(|e| format!("{key}, {certificate}: {e}"))?;
            builder = builder.request_signer(signer);
        }
        (None, None) => {}
        _ => return Err("--signing-key and --certificate go together".to_string()),
    }
    let now = args.now.unwrap_or_else(|| vchecklib::Clock::now_unix(&vchecklib::SystemClock));
    builder = builder.fixed_time(now);
    let verifier = builder.build().map_err(|e| e.to_string())?;
    Ok((policy, verifier, now))
}

fn resources(args: &InspectArgs, now: i64) -> Result<Vec<Resource>, String> {
    let mut resources = Vec::new();
    for (url, path, age) in &args.verify.resources {
        resources.push(Resource { url: url.clone(), bytes: read_input(path)?, fetched_at: now - age });
    }
    Ok(resources)
}

fn verify(args: &[String]) -> Result<u8, String> {
    let args = parse_args(args, Command::Verify)?;
    let (policy, verifier, now) = policy_and_verifier(&args, "verify")?;

    let context = VerifyContext {
        format: args.format,
        presentation: presentation_context(&args)?,
        resources: resources(&args, now)?,
        human_check_confirmed: args.verify.human_check_confirmed,
    };
    let input = CredentialInput::bytes(read_input(&args.path)?);
    let report = verifier.verify_blocking(&input, &policy, &context).map_err(|e| e.to_string())?;
    print(&report, args.json)?;
    if !args.json {
        for url in verifier.required_resources(&input, &context) {
            println!("needs       --resource {url}=<FILE>");
        }
    }
    Ok(exit_code(report.verdict))
}

/// Start an OpenID4VP request: write the transaction, print the request.
fn request(args: &[String]) -> Result<u8, String> {
    use std::io::Write;
    let args = parse_args(args, Command::Request)?;
    let v = &args.verify;
    let required = |value: &Option<String>, name: &str| value.clone().ok_or_else(|| format!("request requires {name}"));
    let path = required(&v.transaction, "--transaction")?;
    let response_uri = required(&v.response_uri, "--response-uri")?;
    if v.request_object.is_some() && v.signing_key.is_none() {
        return Err("--request-object needs --signing-key and --certificate".to_string());
    }
    let (policy, verifier, _) = policy_and_verifier(&args, "request")?;
    let query = match &v.dcql {
        Some(file) => {
            let text = read_text(file, MAX_DCQL_FILE_BYTES)?;
            Some(DcqlQuery::parse(&text).map_err(|e| format!("{file}: {e}"))?)
        }
        None => None,
    };
    let transaction = verifier
        .start_presentation(
            &policy,
            PresentationRequest {
                response_uri,
                request_uri: v.request_uri.clone(),
                client_id: v.client_id.clone(),
                encrypt_response: Some(!v.no_encryption),
                request_uri_post: false,
                query,
                trusted_authorities: Some(!v.no_trusted_authorities),
                nonce: args.nonce.clone(),
                state: v.state.clone(),
                lifetime_secs: v.lifetime,
            },
        )
        .map_err(|e| e.to_string())?;
    // A signing key was given, so an unsigned request is not what was meant.
    if v.signing_key.is_some() && transaction.request_uri().is_none() {
        return Err("--signing-key was given, but this request cannot be signed (a redirect_uri: client \
                    identifier); leave out --signing-key and --certificate, or --client-id"
            .to_string());
    }
    // Sign before anything is written: a transaction without its request
    // object would be of no use.
    let object = match transaction.request_uri() {
        Some(_) => Some(verifier.request_object(&transaction, None).map_err(|e| e.to_string())?),
        None => None,
    };
    // Never overwrite a transaction: it may still be waiting for its response.
    let mut file = private_file().open(&path).map_err(|e| format!("{path}: {e}"))?;
    let stored = serde_json::to_string_pretty(&transaction.to_json()).map_err(|e| e.to_string())?;
    file.write_all(format!("{stored}\n").as_bytes()).map_err(|e| format!("{path}: {e}"))?;

    // Exactly the JWS, no line break: the file is served as it is.
    if let (Some(object), Some(file)) = (&object, &v.request_object) {
        replace_file(file, object)?;
    }

    let endpoint = v.endpoint.as_deref().unwrap_or("openid4vp://");
    let url = transaction.request_url(endpoint);
    let parameters = Value::Object(transaction.request_parameters());
    if args.json {
        let mut output = serde_json::json!({
            "requestUrl": url,
            "request": parameters,
            "responseEncrypted": transaction.is_response_encrypted(),
            "expiresAt": time::format_rfc3339(transaction.expires_at()),
        });
        if let Some(object) = &object {
            output["requestObject"] = Value::String(object.clone());
        }
        println!("{}", serde_json::to_string_pretty(&output).map_err(|e| e.to_string())?);
    } else {
        println!("transaction {path} (answer by {})", time::format_rfc3339(transaction.expires_at()));
        if transaction.is_response_encrypted() {
            println!("            holds the key that decrypts the response: keep it private");
        }
        println!("request     {url}");
        match (&object, &v.request_object, transaction.request_uri()) {
            (Some(_), Some(file), Some(uri)) => {
                println!("object      {file}: serve it at {uri} as application/oauth-authz-req+jwt");
            }
            (Some(object), None, Some(uri)) => {
                println!("object      {object}");
                println!("            serve it at {uri} as application/oauth-authz-req+jwt");
            }
            _ => {}
        }
    }
    Ok(EXIT_OK)
}

/// Verify the response to a request started with `request`.
fn response(args: &[String]) -> Result<u8, String> {
    let args = parse_args(args, Command::Response)?;
    let v = &args.verify;
    let path = v.transaction.clone().ok_or("response requires --transaction")?;
    let (policy, verifier, now) = policy_and_verifier(&args, "response")?;
    // One process at a time per transaction, from reading it to recording
    // that it is used: two responses that arrive together must not both be
    // evaluated against an unused transaction. The lock is on a file of its
    // own, because the transaction file is replaced (a lock on it would stay
    // with the old file). It is released when `lock` is dropped; whoever
    // waited for it then reads the used state. The lock file is left behind.
    if !std::path::Path::new(&path).is_file() {
        return Err(format!("{path}: no such transaction file"));
    }
    let lock_path = format!("{path}.lock");
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("{lock_path}: {e}"))?;
    lock.lock().map_err(|e| format!("{lock_path}: cannot lock: {e}"))?;
    let stored = read_text(&path, MAX_TRANSACTION_FILE_BYTES)?;
    let mut transaction = Transaction::from_json(&stored).map_err(|e| format!("{path}: {e}"))?;
    let was_used = transaction.is_used();

    let body = String::from_utf8(read_input(&args.path)?).map_err(|_| "the response is not UTF-8 text".to_string())?;
    let input = if body.trim_start().starts_with('{') { ResponseInput::Json(body) } else { ResponseInput::Form(body) };
    let context = VerifyContext {
        format: None,
        presentation: None,
        resources: resources(&args, now)?,
        human_check_confirmed: v.human_check_confirmed,
    };
    let needed = verifier.response_required_resources(&transaction, &input, &context);
    let report =
        verifier.verify_response_blocking(&mut transaction, &input, &policy, &context).map_err(|e| e.to_string())?;
    // The transaction is used up. If that cannot be recorded, nothing is
    // reported: an unrecorded acceptance could be repeated.
    // A response that did not belong to the transaction leaves the file alone.
    if transaction.is_used() && !was_used {
        let stored = serde_json::to_string_pretty(&transaction.to_json()).map_err(|e| e.to_string())?;
        replace_file(&path, &format!("{stored}\n"))?;
    }
    drop(lock);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report.to_json()).map_err(|e| e.to_string())?);
    } else {
        let headline = match report.verdict {
            Verdict::Accepted => "ACCEPTED - the response answers the request and satisfies the policy",
            Verdict::Rejected => "REJECTED - the response is not acceptable; see below",
            Verdict::Incomplete => "INCOMPLETE - nothing failed, but the policy is not satisfied",
            Verdict::Unsupported | Verdict::Inspected => "UNSUPPORTED",
        };
        println!("{headline}");
        println!("policy      {} (version {})", report.policy_id, report.policy_version);
        println!("response    {}", report.code.as_str());
        if let Some(detail) = &report.detail {
            println!("            {detail}");
        }
        for credential in &report.credentials {
            println!("\ncredential  {} #{}", credential.query_id, credential.index);
            println!(
                "  [{}] request                     {}",
                mark(credential.query_state),
                credential.query_code.as_str()
            );
            if let Some(detail) = &credential.query_detail {
                println!("         {detail}");
            }
            print_report(&credential.report, "  ");
        }
        for url in needed {
            println!("needs       --resource {url}=<FILE>");
        }
    }
    Ok(exit_code(report.verdict))
}

/// Whether the issuer signature of the credential, or of every credential in
/// a presentation, was verified with a key the caller vouches for. A key the
/// credential brings along (an unanchored certificate, a DID) does not count:
/// anyone can attach one. A presentation without credentials has no issuer
/// signature at all.
fn signatures_verified(report: &vchecklib::VerificationReport) -> bool {
    use vchecklib::KeySource;
    let own = report.check(vchecklib::CheckId::IssuerSignature).state;
    if own == CheckState::NotApplicable {
        !report.embedded.is_empty() && report.embedded.iter().all(signatures_verified)
    } else {
        own == CheckState::Passed
            && matches!(report.signature.key_source, Some(KeySource::CallerSupplied | KeySource::TrustedCertificate))
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("inspect") => inspect(&args[1..]),
        Some("verify") => verify(&args[1..]),
        Some("request") => request(&args[1..]),
        Some("response") => response(&args[1..]),
        Some("formats") => {
            println!("vchecklib core {}", vchecklib::CORE_VERSION);
            for format in vchecklib::enabled_formats() {
                println!("{format}");
            }
            Ok(EXIT_OK)
        }
        Some("--version" | "-V") => {
            println!("vchecklib {} (core {})", env!("CARGO_PKG_VERSION"), vchecklib::CORE_VERSION);
            Ok(EXIT_OK)
        }
        Some("--help" | "-h" | "help") => {
            println!("{USAGE}");
            Ok(EXIT_OK)
        }
        Some(other) => Err(format!("unknown command \"{other}\"")),
        None => Err("no command given".to_string()),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("error: {message}\n\nRun `vchecklib --help` for usage.");
            ExitCode::from(EXIT_ERROR)
        }
    }
}
