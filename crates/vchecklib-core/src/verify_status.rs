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

/// IETF Token Status List, JWT form (draft-ietf-oauth-status-list-22
/// section 8.3).
#[cfg(feature = "status")]
fn token_status_list(
    uri: &str,
    index: u64,
    issuer: &TrustedIssuer,
    max_age_secs: u32,
    options: &VerifyOptions,
    crypto: &dyn CryptoProvider,
) -> StatusOutcome {
    use crate::jose::jws::{self, Algorithm};
    use crate::keys::{self, Outcome};
    use crate::status::{inflate_zlib, token_status, InflateError};

    let resource = match resource(uri, options) {
        Ok(resource) => resource,
        Err(outcome) => return outcome,
    };
    let Ok(text) = std::str::from_utf8(&resource.bytes) else {
        return invalid("the status list token is not text");
    };
    let Ok(jws) = jws::parse_compact(text.trim(), &options.limits) else {
        return invalid("the status list token is not a compact JWS");
    };
    if jws.typ().as_deref() != Some("statuslist+jwt") {
        return invalid("the status list token is not of type statuslist+jwt");
    }

    // The list must be signed by the issuer the trust store registers.
    let inspect = issuer_options(issuer, options);
    let ctx = Ctx::new(crypto, &inspect);
    let candidates = keys::for_jws(&jws.header, issuer.credential_issuer.as_deref(), &ctx);
    let unverified = |detail: &str| unknown(ReasonCode::StatusListSignatureUnverified, detail);
    let Algorithm::Supported(alg) = jws.algorithm else {
        return unverified("the status list token uses a signature algorithm that is not accepted");
    };
    if candidates.chain_failure().is_some() {
        return unverified("the certificate chain of the status list token is invalid");
    }
    match keys::verify_any(crypto, alg, &candidates.keys, jws.signing_input, &jws.signature) {
        Outcome::Valid(key) if key.bound_to_issuer && !ctx.unanchored(&key) => {}
        _ => return unverified("the status list token is not signed by the trusted issuer of the credential"),
    }

    let Ok(claims) = jws.payload_object(&options.limits) else {
        return invalid("the status list token payload is not a JSON object");
    };
    if claims.get("sub").and_then(Value::as_str) != Some(uri) {
        return invalid("the status list token is for another list (sub does not equal the uri)");
    }
    let skew = i64::from(options.clock_skew_secs);
    let (Ok(Some(issued)), Ok(expires)) = (jws::numeric_date(&claims, "iat"), jws::numeric_date(&claims, "exp")) else {
        return invalid("the status list token needs a numeric iat, and exp must be numeric");
    };
    if issued > options.now.saturating_add(skew) {
        return invalid("the status list token is dated in the future");
    }
    if expires.is_some_and(|end| options.now.saturating_sub(skew) > end) {
        return unknown(ReasonCode::StatusListExpired, "the supplied status list token has expired; fetch it again");
    }
    let ttl = match claims.get("ttl") {
        None => None,
        Some(value) => match value.as_i64().filter(|ttl| *ttl > 0) {
            Some(ttl) => Some(ttl),
            None => return invalid("ttl is not a positive integer"),
        },
    };
    if stale(resource.fetched_at, ttl, max_age_secs, options) {
        return unknown(ReasonCode::StatusStale, STALE_DETAIL);
    }

    let list = claims.get("status_list");
    let bits = list.and_then(|l| l.get("bits")).and_then(Value::as_u64).filter(|bits| [1, 2, 4, 8].contains(bits));
    let encoded = list.and_then(|l| l.get("lst")).and_then(Value::as_str);
    let (Some(bits), Some(encoded)) = (bits, encoded) else {
        return invalid("status_list needs bits (1, 2, 4 or 8) and lst");
    };
    let Ok(compressed) = crate::b64::url_decode(encoded) else {
        return invalid("lst is not base64url");
    };
    let bytes = match inflate_zlib(&compressed, options.limits.max_status_list_bytes) {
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
