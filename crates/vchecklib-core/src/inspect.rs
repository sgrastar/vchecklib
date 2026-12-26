//! `inspect`: parse one credential, run every check that can be decided
//! offline, and return a [`Report`]. No acceptance decision is made here.

use crate::crypto::CryptoProvider;
use crate::error::Fail;
use crate::formats;
use crate::keys::KnownKey;
use crate::limits::Limits;
use crate::presentation::PresentationContext;
use crate::report::{CheckId, CheckState, ReasonCode, Report, ReportBuilder, Verdict};

/// A credential handed to the verifier. Text is never interpreted as a
/// location: a URL passed here is reported as a URL, not fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialInput {
    Text(String),
    Bytes(Vec<u8>),
}

impl CredentialInput {
    pub fn text(text: impl Into<String>) -> Self {
        CredentialInput::Text(text.into())
    }

    pub fn bytes(bytes: impl Into<Vec<u8>>) -> Self {
        CredentialInput::Bytes(bytes.into())
    }

    fn len(&self) -> usize {
        match self {
            CredentialInput::Text(t) => t.len(),
            CredentialInput::Bytes(b) => b.len(),
        }
    }
}

/// Restricts detection to one format family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatHint {
    /// SD-JWT VC (`dc+sd-jwt`).
    SdJwt,
    /// JWT-secured W3C credentials and presentations.
    Jwt,
    /// JSON W3C credentials and presentations (Data Integrity).
    W3cJson,
    /// ISO mdoc (CBOR, or its base64url / hex text encoding).
    Mdoc,
}

/// Inputs to `inspect`. Everything environmental is explicit: the core reads
/// no clock and performs no I/O.
#[derive(Debug, Clone)]
pub struct InspectOptions {
    /// Verification time as Unix seconds, supplied by the host.
    pub now: i64,
    /// Tolerance applied to validity boundaries, in seconds.
    pub clock_skew_secs: u32,
    /// Issuer or holder keys already known to the caller.
    pub known_keys: Vec<KnownKey>,
    pub limits: Limits,
    pub format_hint: Option<FormatHint>,
    /// Session values the caller expects a presentation to be bound to.
    pub presentation: Option<PresentationContext>,
    /// Certificates the caller trusts as the root (or as the signer itself)
    /// of an embedded `x5c` / `x5chain`.
    #[cfg(feature = "x509")]
    pub trust_anchors: Vec<crate::x509::TrustAnchor>,
    /// Never let an embedded certificate verify a signature unless its chain
    /// reaches a trust anchor, even when no anchor is configured.
    pub certificates_require_anchor: bool,
}

impl InspectOptions {
    /// Default options for verification time `now` (Unix seconds).
    pub fn at(now: i64) -> Self {
        InspectOptions {
            now,
            clock_skew_secs: 60,
            known_keys: Vec::new(),
            limits: Limits::default(),
            format_hint: None,
            presentation: None,
            #[cfg(feature = "x509")]
            trust_anchors: Vec::new(),
            certificates_require_anchor: false,
        }
    }
}

/// Shared state passed to format adapters.
pub(crate) struct Ctx<'a> {
    pub crypto: &'a dyn CryptoProvider,
    pub options: &'a InspectOptions,
    depth: usize,
}

impl<'a> Ctx<'a> {
    pub fn new(crypto: &'a dyn CryptoProvider, options: &'a InspectOptions) -> Self {
        Ctx { crypto, options, depth: 0 }
    }

    /// Inspect a credential carried inside a presentation. Presentations do
    /// not nest: an embedded presentation is reported as unsupported.
    ///
    /// A format hint and a presentation context describe the input the caller
    /// handed over, not what it contains, so embedded credentials are always
    /// detected on their own and never checked against the session values.
    pub fn embedded(&self, input: &CredentialInput) -> Report {
        let options = InspectOptions { format_hint: None, presentation: None, ..self.options.clone() };
        run(input, &options, self.crypto, self.depth + 1).report
    }

    /// Whether `key` comes from an embedded certificate that the caller's
    /// trust anchors do not vouch for. Once anchors are configured, such a
    /// certificate establishes nothing.
    pub(crate) fn unanchored(&self, key: &crate::keys::ResolvedKey) -> bool {
        (self.has_trust_anchors() || self.options.certificates_require_anchor)
            && key.source == crate::report::KeySource::EmbeddedCertificate
    }

    pub fn is_embedded(&self) -> bool {
        self.depth > 0
    }

    pub fn has_trust_anchors(&self) -> bool {
        #[cfg(feature = "x509")]
        return !self.options.trust_anchors.is_empty();
        #[cfg(not(feature = "x509"))]
        false
    }
}

/// What the router decided the input is.
enum Detected<'a> {
    SdJwt(&'a str),
    Jwt(&'a str),
    Json(&'a str),
    Mdoc(std::borrow::Cow<'a, [u8]>),
}

fn unsupported(code: ReasonCode, detail: &str) -> Fail {
    Fail::unsupported(code, detail)
}

const REQUEST_SCHEMES: [&str; 6] = ["openid4vp", "openid-vc", "haip", "eudi-openid4vp", "mdoc-openid4vp", "mdoc"];

fn url_scheme(text: &str) -> Option<String> {
    let (scheme, _) = text.split_once(':')?;
    let mut chars = scheme.chars();
    if !chars.next()?.is_ascii_alphabetic() || !chars.all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) {
        return None;
    }
    Some(scheme.to_ascii_lowercase())
}

fn decode_binary_text(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 == 0 && text.bytes().all(|c| c.is_ascii_hexdigit()) {
        return (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect();
    }
    crate::b64::url_decode(text).or_else(|_| crate::b64::std_decode(text)).ok()
}

fn looks_like_cbor_container(bytes: &[u8]) -> bool {
    // Major types 4 (array), 5 (map) and 6 (tag).
    matches!(bytes.first(), Some(b) if (0x80..=0xdb).contains(b))
}

fn detect_text<'a>(text: &'a str, hint: Option<FormatHint>) -> Result<Detected<'a>, Fail> {
    let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
    if text.is_empty() {
        return Err(Fail::malformed(ReasonCode::InputEmpty, "the input is empty"));
    }
    match hint {
        Some(FormatHint::SdJwt) => return Ok(Detected::SdJwt(text)),
        Some(FormatHint::Jwt) => return Ok(Detected::Jwt(text)),
        Some(FormatHint::W3cJson) => return Ok(Detected::Json(text)),
        Some(FormatHint::Mdoc) => {
            return decode_binary_text(text).map(|b| Detected::Mdoc(b.into())).ok_or_else(|| {
                Fail::malformed(ReasonCode::MalformedBase64, "mdoc text is neither base64url, base64 nor hex")
            });
        }
        None => {}
    }
    if text.starts_with('{') || text.starts_with('[') {
        return Ok(Detected::Json(text));
    }
    // No supported text encoding contains ':', so a URL is recognized before
    // anything else and is never mistaken for (or fetched as) a credential.
    if let Some(scheme) = url_scheme(text) {
        if scheme == "http" || scheme == "https" {
            return Err(unsupported(
                ReasonCode::InputIsUrl,
                "the input is a URL; vchecklib does not fetch URLs passed as credential text",
            ));
        }
        if REQUEST_SCHEMES.contains(&scheme.as_str()) {
            return Err(unsupported(
                ReasonCode::InputIsPresentationRequest,
                "the input is a presentation or engagement request, not a credential",
            ));
        }
    }
    if text.contains('~') {
        return Ok(Detected::SdJwt(text));
    }
    if crate::jose::jws::looks_like_compact(text) {
        return Ok(Detected::Jwt(text));
    }
    let segments: Vec<&str> = text.split('.').collect();
    if segments.len() == 5
        && segments.iter().all(|p| p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'))
    {
        return Err(unsupported(
            ReasonCode::InputIsEncrypted,
            "the input is a compact JWE; decrypt it before inspection",
        ));
    }
    if let Some(bytes) = decode_binary_text(text) {
        if looks_like_cbor_container(&bytes) {
            return Ok(Detected::Mdoc(bytes.into()));
        }
    }
    Err(unsupported(ReasonCode::FormatUnrecognized, "the input does not match any supported credential format"))
}

fn detect<'a>(input: &'a CredentialInput, hint: Option<FormatHint>) -> Result<Detected<'a>, Fail> {
    match input {
        CredentialInput::Text(text) => detect_text(text, hint),
        CredentialInput::Bytes(bytes) => {
            if bytes.is_empty() {
                return Err(Fail::malformed(ReasonCode::InputEmpty, "the input is empty"));
            }
            if hint == Some(FormatHint::Mdoc) {
                // A file may hold the mdoc as base64url or hex text. Raw CBOR
                // containers never form such text, so there is no ambiguity.
                let decoded = std::str::from_utf8(bytes)
                    .ok()
                    .and_then(|text| decode_binary_text(text.trim_matches(|c: char| c.is_ascii_whitespace())));
                return Ok(Detected::Mdoc(match decoded {
                    Some(decoded) => decoded.into(),
                    None => bytes.as_slice().into(),
                }));
            }
            match std::str::from_utf8(bytes) {
                Ok(text) => detect_text(text, hint),
                Err(_) if hint.is_none() && looks_like_cbor_container(bytes) => {
                    Ok(Detected::Mdoc(bytes.as_slice().into()))
                }
                Err(_) => Err(unsupported(
                    ReasonCode::FormatUnrecognized,
                    "binary input is neither UTF-8 text nor a CBOR structure",
                )),
            }
        }
    }
}

fn dispatch(detected: Detected<'_>, ctx: &Ctx<'_>, b: &mut ReportBuilder) -> Result<(), Fail> {
    #[allow(unused)]
    fn not_enabled(name: &str) -> Result<(), Fail> {
        Err(unsupported(ReasonCode::FormatNotEnabled, &format!("this build does not include the \"{name}\" feature")))
    }
    match detected {
        #[cfg(feature = "sd-jwt")]
        Detected::SdJwt(text) => formats::sd_jwt::inspect(text, ctx, b),
        #[cfg(not(feature = "sd-jwt"))]
        Detected::SdJwt(_) => not_enabled("sd-jwt"),

        #[cfg(feature = "jwt-vc")]
        Detected::Jwt(text) => formats::jwt_vc::inspect(text, ctx, b),
        #[cfg(not(feature = "jwt-vc"))]
        Detected::Jwt(_) => not_enabled("jwt-vc"),

        #[cfg(feature = "w3c-di")]
        Detected::Json(text) => formats::data_integrity::inspect(text, ctx, b),
        #[cfg(not(feature = "w3c-di"))]
        Detected::Json(_) => not_enabled("w3c-di"),

        #[cfg(feature = "mdoc")]
        Detected::Mdoc(bytes) => formats::mdoc::inspect(&bytes, ctx, b),
        #[cfg(not(feature = "mdoc"))]
        Detected::Mdoc(_) => not_enabled("mdoc"),
    }
}

/// Set the verdict of a credential that parsed.
///
/// A check that definitely failed (bad signature, digest mismatch, expiry,
/// invalid holder proof, wrong nonce) makes the report `rejected`, and so does
/// a rejected credential inside a presentation. Checks that are merely
/// `unknown` leave it `inspected`: `inspect` decides nothing about trust,
/// status or policy.
pub(crate) fn finish_parsed(b: &mut ReportBuilder) {
    debug_assert_eq!(b.state(CheckId::Format), CheckState::Passed);
    if b.report.checks.iter().any(|c| c.state == CheckState::Failed)
        || b.report.embedded.iter().any(|e| e.verdict == Verdict::Rejected)
    {
        // A definite failure outranks "cannot be checked".
        b.report.verdict = Verdict::Rejected;
    } else if b.report.check(CheckId::IssuerSignature).code == ReasonCode::AlgorithmUnsupported {
        b.report.verdict = Verdict::Unsupported;
        b.report.claims.clear();
    } else {
        b.report.verdict = Verdict::Inspected;
    }
}

/// Report for input that could not be processed. Nothing from such input is
/// presented as content; only the format label survives.
pub(crate) fn failed_report(now: i64, partial: ReportBuilder, fail: Fail) -> ReportBuilder {
    let mut fresh = ReportBuilder::new(now);
    fresh.report.format = partial.report.format;
    fresh.report.format_profile = partial.report.format_profile;
    let (state, verdict) = if fail.unsupported {
        (CheckState::Unknown, Verdict::Unsupported)
    } else {
        (CheckState::Failed, Verdict::Rejected)
    };
    fresh.set_detail(CheckId::Format, state, fail.code, Some(fail.detail));
    fresh.report.verdict = verdict;
    fresh
}

fn run(input: &CredentialInput, options: &InspectOptions, crypto: &dyn CryptoProvider, depth: usize) -> ReportBuilder {
    let ctx = Ctx { depth, ..Ctx::new(crypto, options) };
    let mut b = ReportBuilder::new(options.now);

    let result = if input.len() > options.limits.max_input_bytes {
        Err(Fail::malformed(ReasonCode::InputTooLarge, "the input exceeds the configured size limit"))
    } else {
        detect(input, options.format_hint).and_then(|detected| dispatch(detected, &ctx, &mut b))
    };

    match result {
        Ok(()) => finish_parsed(&mut b),
        Err(fail) => b = failed_report(options.now, b, fail),
    }
    b
}

/// `inspect`, keeping what `verify` needs beyond the report.
pub(crate) fn inspect_detailed(
    input: &CredentialInput,
    options: &InspectOptions,
    crypto: &dyn CryptoProvider,
) -> ReportBuilder {
    run(input, options, crypto, 0)
}

/// Inspect a credential or presentation.
///
/// This never fails: malformed, unsupported and oversized inputs produce a
/// report whose `format` check explains the problem. The returned verdict is
/// [`Verdict::Inspected`], [`Verdict::Unsupported`] or [`Verdict::Rejected`]
/// (unparseable input, or a check that definitely failed); `inspect` never
/// returns [`Verdict::Accepted`].
pub fn inspect(input: &CredentialInput, options: &InspectOptions, crypto: &dyn CryptoProvider) -> Report {
    run(input, options, crypto, 0).report
}
