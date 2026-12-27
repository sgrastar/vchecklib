//! Evaluation of a status reference against lists the host supplied.

use crate::crypto::CryptoProvider;
use crate::inspect::{self, CredentialInput, Ctx, InspectOptions};
use crate::report::{CheckId, CheckState, KeySource, ReasonCode};
use crate::status::{BitstringEntry, StatusRef};
use crate::trust::TrustedIssuer;
use crate::verify::{Resource, VerifyOptions};
use serde_json::Value;

pub(crate) struct StatusOutcome {
    pub state: CheckState,
    pub code: ReasonCode,
    pub detail: String,
}

fn outcome(state: CheckState, code: ReasonCode, detail: impl Into<String>) -> StatusOutcome {
    StatusOutcome { state, code, detail: detail.into() }
}

fn unknown(code: ReasonCode, detail: impl Into<String>) -> StatusOutcome {
    outcome(CheckState::Unknown, code, detail)
}

fn invalid(detail: impl Into<String>) -> StatusOutcome {
    unknown(ReasonCode::StatusListInvalid, detail)
}

/// `inspect` options that hold only this issuer's keys and certificates.
fn issuer_options(issuer: &TrustedIssuer, options: &VerifyOptions) -> InspectOptions {
    let mut inspect = InspectOptions::at(options.now);
    inspect.clock_skew_secs = options.clock_skew_secs;
    inspect.limits = options.limits.clone();
    inspect.known_keys = issuer.keys.clone();
    inspect.certificates_require_anchor = true;
    #[cfg(feature = "x509")]
    {
        inspect.trust_anchors = issuer.certificates.clone();
    }
    inspect
}

/// The list at `url`, or why it cannot be used.
fn resource<'a>(url: &str, options: &'a VerifyOptions) -> Result<&'a Resource, StatusOutcome> {
    if !url.starts_with("https://") {
        return Err(unknown(ReasonCode::StatusMethodUnsupported, "the status list is not at an https URL"));
    }
    options
        .resources
        .iter()
        .find(|r| r.url == url)
        // The URL is not repeated here: it comes from the credential and may
        // identify the holder. `required_resources` returns it.
        .ok_or_else(|| {
            unknown(ReasonCode::StatusResourceRequired, "the status list this credential references was not supplied")
        })
}

/// Whether a list fetched at `fetched_at` is too old, given the policy and
/// the time to live the list itself states.
fn stale(fetched_at: i64, ttl_secs: Option<i64>, max_age_secs: u32, options: &VerifyOptions) -> bool {
    let allowed = ttl_secs.map_or(i64::from(max_age_secs), |ttl| ttl.min(i64::from(max_age_secs)));
    // A fetch time in the future says nothing about how old the list is.
    let in_future = fetched_at > options.now.saturating_add(i64::from(options.clock_skew_secs));
    in_future || fetched_at.saturating_add(allowed) < options.now
}

const STALE_DETAIL: &str = "the supplied status list was fetched too long ago; fetch it again";

pub(crate) fn evaluate(
    reference: &StatusRef,
    issuer: &TrustedIssuer,
    max_age_secs: u32,
    options: &VerifyOptions,
    crypto: &dyn CryptoProvider,
) -> StatusOutcome {
    match reference {
        StatusRef::Unsupported(detail) => unknown(ReasonCode::StatusMethodUnsupported, *detail),
        StatusRef::Malformed(detail) => outcome(CheckState::Failed, ReasonCode::StatusReferenceMalformed, *detail),
        StatusRef::TokenStatusList { uri, index } => {
            token_status_list(uri, *index, issuer, max_age_secs, options, crypto)
        }
        StatusRef::Bitstring(entries) => {
            // Every entry counts; report the worst result.
            let rank = |o: &StatusOutcome| match o.state {
                CheckState::Failed => 0,
                CheckState::Passed => 2,
                _ => 1,
            };
            entries
                .iter()
                .map(|entry| bitstring(entry, issuer, max_age_secs, options, crypto))
                .min_by_key(rank)
                .unwrap_or_else(|| invalid("no status entry"))
        }
    }
}

#[cfg(not(feature = "status"))]
fn token_status_list(
    _: &str,
    _: u64,
    _: &TrustedIssuer,
    _: u32,
    _: &VerifyOptions,
    _: &dyn CryptoProvider,
) -> StatusOutcome {
    unknown(ReasonCode::StatusMethodUnsupported, "status lists are not enabled in this build")
}

#[cfg(not(feature = "status"))]
fn bitstring(
    _: &BitstringEntry,
    _: &TrustedIssuer,
    _: u32,
    _: &VerifyOptions,
    _: &dyn CryptoProvider,
) -> StatusOutcome {
    unknown(ReasonCode::StatusMethodUnsupported, "status lists are not enabled in this build")
}

/// What a Status List Token states, once its signature is verified.
#[cfg(feature = "status")]
struct ListClaims {
    subject: Option<String>,
    /// `None`: missing or not an integer.
    issued: Option<i64>,
    /// `Err`: present and not an integer.
    expires: Result<Option<i64>, ()>,
    time_to_live: Result<Option<i64>, ()>,
    not_before: Result<Option<i64>, ()>,
    /// Whether the token names an audience.
    has_audience: bool,
    bits: Option<u64>,
    /// The compressed list; `Err` says why it cannot be read.
    compressed: Result<Vec<u8>, &'static str>,
}

#[cfg(feature = "status")]
fn unverified(detail: &str) -> StatusOutcome {
    unknown(ReasonCode::StatusListSignatureUnverified, detail)
}

/// Whether the key that verified a list is one the trust store registers
/// for the issuer: a registered key, a key under a registered certificate,
/// or the key of the DID the issuer is registered as. A key that a DID in
/// the token itself encodes says nothing when the issuer is registered
/// without an identifier (by certificate alone, as for an mdoc).
#[cfg(feature = "status")]
fn registered_for(key: &crate::keys::ResolvedKey, issuer: &TrustedIssuer, ctx: &Ctx<'_>) -> bool {
    let by_registration = matches!(key.source, KeySource::CallerSupplied | KeySource::TrustedCertificate);
    key.bound_to_issuer && !ctx.unanchored(key) && (by_registration || issuer.credential_issuer.is_some())
}

/// IETF Token Status List (draft-ietf-oauth-status-list-22 section 8.3).
/// The token may be in JWT or in CWT form, whatever the form of the
/// credential: the specification does not tie the two together, and a host
/// that fetches without an `Accept` header gets what the server prefers.
#[cfg(feature = "status")]
fn token_status_list(
    uri: &str,
    index: u64,
    issuer: &TrustedIssuer,
    max_age_secs: u32,
    options: &VerifyOptions,
    crypto: &dyn CryptoProvider,
) -> StatusOutcome {
    use crate::status::{inflate_zlib, token_status, InflateError};

    let resource = match resource(uri, options) {
        Ok(resource) => resource,
        Err(outcome) => return outcome,
    };
    // The list must be signed by the issuer the trust store registers.
    let inspect = issuer_options(issuer, options);
    let ctx = Ctx::new(crypto, &inspect);
    if resource.bytes.len() > options.limits.max_input_bytes {
        return invalid("the status list token is larger than the configured input limit");
    }
    // A CWT is a tagged COSE message (section 5.2), so it starts with a CBOR
    // tag (major type 6, in any encoding of the tag number); a compact JWS
    // starts with a letter.
    let read = match resource.bytes.first() {
        Some(first) if first >> 5 == 6 => cwt_claims(&resource.bytes, issuer, &ctx),
        _ => jwt_claims(&resource.bytes, issuer, &ctx),
    };
    let claims = match read {
        Ok(claims) => claims,
        Err(outcome) => return outcome,
    };

    if claims.subject.as_deref() != Some(uri) {
        return invalid("the status list token is for another list (its subject does not equal the uri)");
    }
    let skew = i64::from(options.clock_skew_secs);
    let (Some(issued), Ok(expires)) = (claims.issued, claims.expires) else {
        return invalid("the status list token needs a numeric issued-at time, and its expiry must be numeric");
    };
    if issued > options.now.saturating_add(skew) {
        return invalid("the status list token is dated in the future");
    }
    // Expired at the expiry time itself (RFC 7519 section 4.1.4).
    if expires.is_some_and(|end| options.now.saturating_sub(skew) >= end) {
        return unknown(ReasonCode::StatusListExpired, "the supplied status list token has expired; fetch it again");
    }
    match claims.not_before {
        Ok(None) => {}
        Ok(Some(start)) if start <= options.now.saturating_add(skew) => {}
        Ok(Some(_)) => return invalid("the status list token is not valid yet"),
        Err(()) => return invalid("the not-before time of the status list token is not numeric"),
    }
    // The specification defines no audience for a list; one that names an
    // audience cannot be matched against anything.
    if claims.has_audience {
        return invalid("the status list token is restricted to an audience");
    }
    let Ok(ttl) = claims.time_to_live else {
        return invalid("the time to live is not a positive integer");
    };
    if stale(resource.fetched_at, ttl, max_age_secs, options) {
        return unknown(ReasonCode::StatusStale, STALE_DETAIL);
    }

    let (Some(bits), Ok(compressed)) = (claims.bits.filter(|bits| [1, 2, 4, 8].contains(bits)), &claims.compressed)
    else {
        return invalid(claims.compressed.err().unwrap_or("the status list needs bits (1, 2, 4 or 8) and lst"));
    };
    let bytes = match inflate_zlib(compressed, options.limits.max_status_list_bytes) {
        Ok(bytes) => bytes,
        Err(InflateError::TooLarge) => return invalid("the status list is larger than the configured limit"),
        Err(InflateError::Malformed) => return invalid("lst is not ZLIB-compressed data"),
    };
    match token_status(&bytes, bits as u8, index) {
        None => outcome(
            CheckState::Failed,
            ReasonCode::StatusIndexOutOfRange,
            "the status index is outside the status list",
        ),
        Some(0) => outcome(CheckState::Passed, ReasonCode::StatusValid, "the status list says VALID"),
        Some(1) => outcome(
            CheckState::Failed,
            ReasonCode::StatusRevoked,
            "the status list says INVALID: the credential was revoked",
        ),
        Some(2) => outcome(CheckState::Failed, ReasonCode::StatusSuspended, "the status list says SUSPENDED"),
        Some(value) => unknown(
            ReasonCode::StatusValueUnsupported,
            format!("the status list states the application-specific or unregistered value {value}"),
        ),
    }
}

/// JWT form (section 5.1).
#[cfg(feature = "status")]
fn jwt_claims(bytes: &[u8], issuer: &TrustedIssuer, ctx: &Ctx<'_>) -> Result<ListClaims, StatusOutcome> {
    use crate::jose::jws::{self, Algorithm};
    use crate::keys::{self, Outcome};

    let limits = &ctx.options.limits;
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Err(invalid("the status list token is neither text nor a CWT"));
    };
    let Ok(jws) = jws::parse_compact(text.trim(), limits) else {
        return Err(invalid("the status list token is not a compact JWS"));
    };
    if jws.typ().as_deref() != Some("statuslist+jwt") {
        return Err(invalid("the status list token is not of type statuslist+jwt"));
    }
    let candidates = keys::for_jws(&jws.header, issuer.credential_issuer.as_deref(), ctx);
    let Algorithm::Supported(alg) = jws.algorithm else {
        return Err(unverified("the status list token uses a signature algorithm that is not accepted"));
    };
    if candidates.chain_failure().is_some() {
        return Err(unverified("the certificate chain of the status list token is invalid"));
    }
    match keys::verify_any(ctx.crypto, alg, &candidates.keys, jws.signing_input, &jws.signature) {
        Outcome::Valid(key) if registered_for(&key, issuer, ctx) => {}
        _ => return Err(unverified("the status list token is not signed by the trusted issuer of the credential")),
    }

    let Ok(claims) = jws.payload_object(limits) else {
        return Err(invalid("the status list token payload is not a JSON object"));
    };
    let list = claims.get("status_list");
    Ok(ListClaims {
        subject: claims.get("sub").and_then(Value::as_str).map(str::to_string),
        issued: jws::numeric_date(&claims, "iat").ok().flatten(),
        expires: jws::numeric_date(&claims, "exp").map_err(|_| ()),
        time_to_live: match claims.get("ttl") {
            None => Ok(None),
            Some(value) => value.as_i64().filter(|ttl| *ttl > 0).map(Some).ok_or(()),
        },
        not_before: jws::numeric_date(&claims, "nbf").map_err(|_| ()),
        has_audience: claims.contains_key("aud"),
        bits: list.and_then(|l| l.get("bits")).and_then(Value::as_u64),
        compressed: match list.and_then(|l| l.get("lst")).and_then(Value::as_str) {
            None => Err("the status list needs bits (1, 2, 4 or 8) and lst"),
            Some(encoded) => crate::b64::url_decode(encoded).map_err(|_| "lst is not base64url"),
        },
    })
}

#[cfg(all(feature = "status", not(feature = "mdoc")))]
fn cwt_claims(_: &[u8], _: &TrustedIssuer, _: &Ctx<'_>) -> Result<ListClaims, StatusOutcome> {
    Err(unknown(ReasonCode::StatusMethodUnsupported, "status list tokens in CWT form are not enabled in this build"))
}

/// CWT form (section 5.2): a tagged COSE_Sign1 whose payload is a CWT
/// claims set, with the list as raw bytes.
#[cfg(all(feature = "status", feature = "mdoc"))]
fn cwt_claims(bytes: &[u8], issuer: &TrustedIssuer, ctx: &Ctx<'_>) -> Result<ListClaims, StatusOutcome> {
    use crate::formats::cbor::{self, Cbor, Node};
    use crate::formats::cose::{self, CoseAlgorithm};
    use crate::keys::{self, Candidates, Outcome};

    const SUBJECT: i128 = 2;
    const EXPIRES: i128 = 4;
    const ISSUED: i128 = 6;
    const AUDIENCE: i128 = 3;
    const NOT_BEFORE: i128 = 5;
    const TIME_TO_LIVE: i128 = 65534;
    const STATUS_LIST: i128 = 65533;

    let limits = &ctx.options.limits;
    let Ok(token) = cbor::decode(bytes, limits) else {
        return Err(invalid("the status list token is not well-formed CBOR"));
    };
    match &token.value {
        Cbor::Tag(18, _) => {}
        Cbor::Tag(17, _) => {
            return Err(unverified("the status list token is secured with a MAC, which a verifier cannot check"))
        }
        _ => return Err(invalid("the status list token is not a tagged COSE_Sign1")),
    }
    let Ok(sign1) = cose::parse_sign1(&token, limits) else {
        return Err(invalid("the status list token is not a COSE_Sign1 this build can read"));
    };
    // The media type, or the CoAP Content-Format registered for it.
    const CONTENT_FORMAT: i128 = 279;
    if sign1.typ != Some("application/statuslist+cwt") && sign1.typ_content_format != Some(CONTENT_FORMAT) {
        return Err(invalid("the status list token is not of type application/statuslist+cwt"));
    }
    let Some(payload) = sign1.payload else {
        return Err(invalid("the status list token has no payload"));
    };
    let CoseAlgorithm::Supported(alg) = sign1.algorithm else {
        return Err(unverified("the status list token uses a signature algorithm that is not accepted"));
    };
    if sign1.kid_is_not_bytes {
        return Err(invalid("the kid of the status list token is not a byte string"));
    }
    // A registered key is named by text. A kid that is not text names none
    // of them: only keys registered without a name can answer, as for a
    // name that no key has.
    let known = &ctx.options.known_keys;
    let registered = match sign1.kid.map(std::str::from_utf8) {
        None => keys::known(known, None, issuer.credential_issuer.as_deref()),
        Some(Ok(kid)) => keys::known(known, Some(kid), issuer.credential_issuer.as_deref()),
        Some(Err(_)) => {
            let mut unnamed = keys::known(known, None, issuer.credential_issuer.as_deref());
            unnamed.retain(|key| key.origin.and_then(|index| known.get(index)).is_some_and(|k| k.kid().is_none()));
            unnamed
        }
    };
    let mut candidates = Candidates { keys: registered, problems: Vec::new() };
    // A certificate outside the protected header is not covered by the
    // signature (RFC 9360 section 2): another certificate for the same key
    // could be put in its place.
    if !sign1.x5chain.is_empty() && !sign1.x5chain_protected {
        return Err(invalid("the certificate of the status list token is not in the protected header"));
    }
    keys::from_chain(&sign1.x5chain, ctx, &mut candidates);
    if candidates.chain_failure().is_some() {
        return Err(unverified("the certificate chain of the status list token is invalid"));
    }
    let message = cose::sig_structure(sign1.protected, b"", payload);
    match keys::verify_any(ctx.crypto, alg, &candidates.keys, &message, sign1.signature) {
        Outcome::Valid(key) if registered_for(&key, issuer, ctx) => {}
        _ => return Err(unverified("the status list token is not signed by the trusted issuer of the credential")),
    }

    let Some(claims) = cbor::decode(payload, limits).ok().filter(|claims| claims.as_map().is_some()) else {
        return Err(invalid("the status list token payload is not a CBOR map"));
    };
    // A NumericDate may be a floating-point number (RFC 8392 section 2);
    // only whole seconds are read.
    let seconds = |label: i128| claims.get_int(label).map(|n| n.as_int().and_then(|v| i64::try_from(v).ok()));
    let list = claims.get_int(STATUS_LIST);
    Ok(ListClaims {
        subject: claims.get_int(SUBJECT).and_then(Node::as_text).map(str::to_string),
        issued: seconds(ISSUED).flatten(),
        expires: seconds(EXPIRES).map_or(Ok(None), |end| end.map(Some).ok_or(())),
        time_to_live: seconds(TIME_TO_LIVE).map_or(Ok(None), |ttl| ttl.filter(|ttl| *ttl > 0).map(Some).ok_or(())),
        not_before: seconds(NOT_BEFORE).map_or(Ok(None), |start| start.map(Some).ok_or(())),
        has_audience: claims.get_int(AUDIENCE).is_some(),
        bits: list.and_then(|l| l.get("bits")).and_then(Node::as_int).and_then(|bits| u64::try_from(bits).ok()),
        compressed: match list.and_then(|l| l.get("lst")) {
            None => Err("the status list needs bits (1, 2, 4 or 8) and lst"),
            Some(lst) => lst.as_bytes().map(<[u8]>::to_vec).ok_or("lst is not a byte string"),
        },
    })
}

/// W3C Bitstring Status List v1.0, validate algorithm (section 3.2).
#[cfg(feature = "status")]
fn bitstring(
    entry: &BitstringEntry,
    issuer: &TrustedIssuer,
    max_age_secs: u32,
    options: &VerifyOptions,
    crypto: &dyn CryptoProvider,
) -> StatusOutcome {
    use crate::status::{bitstring_bit, inflate_gzip, InflateError, BITSTRING_MINIMUM_ENTRIES};

    let resource = match resource(&entry.list, options) {
        Ok(resource) => resource,
        Err(outcome) => return outcome,
    };
    // The list is itself a credential: all of its checks apply.
    let inspect = issuer_options(issuer, options);
    let list = inspect::inspect_detailed(&CredentialInput::bytes(resource.bytes.clone()), &inspect, crypto);
    if list.state(CheckId::Format) != CheckState::Passed || !list.report.embedded.is_empty() {
        return invalid("the status list is not a credential this build can read");
    }
    // A list is a W3C credential. A credential of another format could be
    // made to show the same type and claim names.
    if !matches!(list.report.format.as_deref(), Some("vc+jwt" | "jwt_vc_json" | "ldp_vc")) {
        return invalid("the status list is not a W3C verifiable credential");
    }
    let by_registered_key =
        matches!(list.report.signature.key_source, Some(KeySource::CallerSupplied | KeySource::TrustedCertificate));
    let same_issuer = issuer.credential_issuer.is_some()
        && list.report.issuer.as_ref().and_then(|i| i.id.as_deref()) == issuer.credential_issuer.as_deref();
    if list.state(CheckId::IssuerSignature) != CheckState::Passed || !(by_registered_key || same_issuer) {
        return unknown(
            ReasonCode::StatusListSignatureUnverified,
            "the status list credential is not signed by the trusted issuer of the credential",
        );
    }
    match (list.state(CheckId::TimeValidity), list.report.check(CheckId::TimeValidity).code) {
        (CheckState::Failed, ReasonCode::Expired) => {
            return unknown(
                ReasonCode::StatusListExpired,
                "the supplied status list credential has expired; fetch it again",
            )
        }
        (CheckState::Failed, _) => return invalid("the status list credential is not valid at the verification time"),
        _ => {}
    }
    if !list.report.credential_types.iter().any(|t| t == "BitstringStatusListCredential") {
        return invalid("the status list is not a BitstringStatusListCredential");
    }
    let subject = |name: &str| {
        let id = format!("credentialSubject.{name}");
        let covered = |c: &&crate::report::Claim| c.id == id && c.integrity == crate::report::ClaimIntegrity::Verified;
        list.report.claims.iter().find(covered).map(|c| &c.value)
    };
    if subject("type").and_then(Value::as_str) != Some("BitstringStatusList") {
        return invalid("the subject of the status list is not a BitstringStatusList");
    }
    let purpose_matches = match subject("statusPurpose") {
        Some(Value::String(one)) => *one == entry.purpose,
        Some(Value::Array(many)) => many.iter().any(|p| p.as_str() == Some(entry.purpose.as_str())),
        _ => false,
    };
    if !purpose_matches {
        return invalid("the status list serves another purpose than the entry states");
    }
    // ttl is in milliseconds (section 2.2).
    let ttl = subject("ttl").and_then(Value::as_i64).filter(|ttl| *ttl > 0).map(|ms| ms / 1000);
    if stale(resource.fetched_at, ttl, max_age_secs, options) {
        return unknown(ReasonCode::StatusStale, STALE_DETAIL);
    }
    // Multibase base64url (prefix "u") of the GZIP-compressed bitstring.
    let Some(encoded) = subject("encodedList").and_then(Value::as_str).and_then(|e| e.strip_prefix('u')) else {
        return invalid("encodedList is not multibase base64url");
    };
    let Ok(compressed) = crate::b64::url_decode(encoded) else {
        return invalid("encodedList is not base64url");
    };
    let bits = match inflate_gzip(&compressed, options.limits.max_status_list_bytes) {
        Ok(bits) => bits,
        Err(InflateError::TooLarge) => return invalid("the status list is larger than the configured limit"),
        Err(InflateError::Malformed) => return invalid("encodedList is not GZIP-compressed data"),
    };
    if (bits.len() as u64) * 8 < BITSTRING_MINIMUM_ENTRIES {
        return invalid("the status list is shorter than the 131,072 entries the specification requires");
    }
    match (bitstring_bit(&bits, entry.index), entry.purpose.as_str()) {
        (None, _) => outcome(
            CheckState::Failed,
            ReasonCode::StatusIndexOutOfRange,
            "the status index is outside the status list",
        ),
        (Some(false), _) => {
            outcome(CheckState::Passed, ReasonCode::StatusValid, "no revocation or suspension is recorded")
        }
        (Some(true), "suspension") => {
            outcome(CheckState::Failed, ReasonCode::StatusSuspended, "the status list records a suspension")
        }
        (Some(true), _) => {
            outcome(CheckState::Failed, ReasonCode::StatusRevoked, "the status list records a revocation")
        }
    }
}
