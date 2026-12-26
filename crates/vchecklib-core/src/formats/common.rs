//! Check bookkeeping shared by the format adapters.

use crate::crypto::SignatureAlgorithm;
use crate::inspect::Ctx;
use crate::jose::jws::{Algorithm, Jws};
use crate::keys::{self, Candidates, Outcome};
use crate::report::{
    CheckId, CheckState, ClaimIntegrity, IssuerInfo, KeySource, NameSource, ReasonCode, ReportBuilder, Validity,
};

/// Result of the issuer-signature step, as far as claim integrity is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigState {
    Verified,
    Unverified,
    Failed,
}

impl SigState {
    pub fn integrity(self) -> ClaimIntegrity {
        match self {
            SigState::Verified => ClaimIntegrity::Verified,
            SigState::Unverified => ClaimIntegrity::Unverified,
            SigState::Failed => ClaimIntegrity::Failed,
        }
    }
}

/// Bound attacker-controlled strings that are echoed into a report.
pub(crate) fn clip(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

const NO_KEY_DETAIL: &str =
    "no verification key is available offline; supply the issuer key as a known key (inspect performs no network resolution)";

/// Verify an issuer signature against the candidate keys and record the
/// `issuer_signature` check.
pub(crate) fn record_issuer_signature(
    ctx: &Ctx<'_>,
    b: &mut ReportBuilder,
    alg: SignatureAlgorithm,
    candidates: &Candidates,
    message: &[u8],
    signature: &[u8],
) -> SigState {
    let id = CheckId::IssuerSignature;
    // A certificate chain that leads to a trust anchor and breaks a rule is a
    // failure whatever other key might verify the signature.
    if let Some(problem) = candidates.chain_failure() {
        b.set_detail(id, CheckState::Failed, problem.code, Some(problem.detail.clone()));
        return SigState::Failed;
    }
    match keys::verify_any(ctx.crypto, alg, &candidates.keys, message, signature) {
        Outcome::Valid(key) => {
            b.report.signature.key_source = Some(key.source);
            if let Some(cert) = &key.certificate {
                let issuer = b.report.issuer.get_or_insert(IssuerInfo {
                    id: None,
                    display_name: None,
                    name_source: NameSource::SelfAsserted,
                });
                if issuer.display_name.is_none() {
                    issuer.display_name = Some(cert.subject.clone());
                    issuer.name_source = if cert.chain_validated {
                        NameSource::ValidatedCertificate
                    } else {
                        NameSource::UnvalidatedCertificate
                    };
                }
            }
            b.report.signature.certificate = key.certificate.clone();
            if ctx.unanchored(&key) {
                b.set_detail(id, CheckState::Unknown, ReasonCode::CertificateNotAnchored, Some(NOT_ANCHORED_DETAIL));
                SigState::Unverified
            } else if key.bound_to_issuer {
                b.key_origin = key.origin.map(|origin| (key.source, origin));
                // The chain the credential carries counts for a request that
                // names an authority even when a registered key, tried first,
                // verified the signature: it is the same key, and the chain
                // was validated up to a trust anchor.
                b.report.authority_key_ids = candidates
                    .keys
                    .iter()
                    .filter(|other| other.source == KeySource::TrustedCertificate && other.key == key.key)
                    .flat_map(|other| other.authority_key_ids.iter().cloned())
                    .collect();
                let detail = match key.source {
                    KeySource::CallerSupplied => "verified with a caller-supplied key",
                    KeySource::EmbeddedCertificate => {
                        "verified with the key of the embedded certificate; the certificate chain was not validated"
                    }
                    KeySource::TrustedCertificate => {
                        "verified with the key of the embedded certificate, whose chain validates to a caller-supplied trust anchor; revocation was not checked"
                    }
                    KeySource::DidKey | KeySource::DidJwk => "verified with the key encoded in the issuer DID",
                };
                b.set_detail(id, CheckState::Passed, ReasonCode::SignatureValid, Some(detail));
                SigState::Verified
            } else {
                b.set_detail(
                    id,
                    CheckState::Unknown,
                    ReasonCode::SignatureValidKeyNotBoundToIssuer,
                    Some("the signature verifies, but the signing key is not shown to belong to the stated issuer"),
                );
                SigState::Unverified
            }
        }
        Outcome::Invalid => {
            b.set_detail(id, CheckState::Failed, ReasonCode::SignatureInvalid, Some("the signature does not verify"));
            SigState::Failed
        }
        Outcome::KeyMismatch => {
            b.set_detail(
                id,
                CheckState::Failed,
                ReasonCode::KeyAlgorithmMismatch,
                Some("no available key is of the type required by the signature algorithm"),
            );
            SigState::Failed
        }
        Outcome::AlgorithmUnsupported => {
            b.set_detail(
                id,
                CheckState::Unknown,
                ReasonCode::AlgorithmUnsupported,
                Some("the crypto provider does not implement the signature algorithm"),
            );
            SigState::Unverified
        }
        Outcome::NoKey => match candidates.problems.first() {
            Some(problem) => {
                let failed = problem.is_definite();
                b.set_detail(
                    id,
                    if failed { CheckState::Failed } else { CheckState::Unknown },
                    problem.code,
                    Some(problem.detail.clone()),
                );
                if failed {
                    SigState::Failed
                } else {
                    SigState::Unverified
                }
            }
            None => {
                b.set_detail(id, CheckState::Unknown, ReasonCode::KeyNotAvailable, Some(NO_KEY_DETAIL));
                SigState::Unverified
            }
        },
    }
}

/// Issuer-signature step for a JWS-secured credential.
pub(crate) fn record_jws_issuer_signature(
    ctx: &Ctx<'_>,
    b: &mut ReportBuilder,
    jws: &Jws<'_>,
    issuer: Option<&str>,
) -> SigState {
    b.report.signature.algorithm = Some(clip(jws.algorithm.name(), 32));
    b.report.signature.key_id = jws.kid().map(|k| clip(k, 512));
    match &jws.algorithm {
        Algorithm::NotAllowed(_) => {
            b.set_detail(
                CheckId::IssuerSignature,
                CheckState::Failed,
                ReasonCode::AlgorithmNotAllowed,
                Some("unsigned and MAC-protected tokens are never accepted as credentials"),
            );
            SigState::Failed
        }
        Algorithm::Unsupported(_) => {
            b.set_detail(
                CheckId::IssuerSignature,
                CheckState::Unknown,
                ReasonCode::AlgorithmUnsupported,
                Some("the signature algorithm is not supported by this build"),
            );
            SigState::Unverified
        }
        Algorithm::Supported(alg) => {
            let candidates = keys::for_jws(&jws.header, issuer, ctx);
            record_issuer_signature(ctx, b, *alg, &candidates, jws.signing_input, &jws.signature)
        }
    }
}

/// Record `disclosed_claims_integrity` for claims whose protection is intact
/// as far as structure goes; the final state depends on the signature.
pub(crate) fn record_integrity(b: &mut ReportBuilder, sig: SigState, ok_code: ReasonCode) {
    let id = CheckId::DisclosedClaimsIntegrity;
    match sig {
        SigState::Verified => b.set(id, CheckState::Passed, ok_code),
        SigState::Unverified => b.set_detail(
            id,
            CheckState::Unknown,
            ReasonCode::IntegrityRequiresSignature,
            Some("the claims are structurally consistent, but the issuer signature protecting them was not verified"),
        ),
        SigState::Failed => b.set_detail(
            id,
            CheckState::Failed,
            ReasonCode::SignatureInvalid,
            Some("the issuer signature protecting the claims did not verify"),
        ),
    }
}

/// Record `time_validity` from the signed validity window.
pub(crate) fn record_time(ctx: &Ctx<'_>, b: &mut ReportBuilder, validity: Validity, malformed: bool) {
    b.report.validity = validity;
    let id = CheckId::TimeValidity;
    let now = ctx.options.now;
    let skew = i64::from(ctx.options.clock_skew_secs);
    if malformed {
        b.set_detail(
            id,
            CheckState::Failed,
            ReasonCode::InvalidTimeClaim,
            Some("a validity value is missing where required or is not a valid timestamp"),
        );
    } else if validity.not_before.is_some_and(|nbf| now.saturating_add(skew) < nbf) {
        b.set(id, CheckState::Failed, ReasonCode::NotYetValid);
    } else if validity.expires_at.is_some_and(|exp| now.saturating_sub(skew) >= exp) {
        b.set(id, CheckState::Failed, ReasonCode::Expired);
    } else if validity.not_before.is_none() && validity.expires_at.is_none() {
        b.set_detail(
            id,
            CheckState::NotApplicable,
            ReasonCode::NoValidityInfo,
            Some("the credential states neither a start nor an end of validity"),
        );
    } else {
        b.set(id, CheckState::Passed, ReasonCode::WithinValidity);
    }
}

/// Record `credential_status` and keep the reference for `verify`.
/// `inspect` never fetches status information.
pub(crate) fn record_status(b: &mut ReportBuilder, reference: Option<crate::status::StatusRef>) {
    if reference.is_some() {
        b.set_detail(
            CheckId::CredentialStatus,
            CheckState::NotRun,
            ReasonCode::StatusNotChecked,
            Some("the credential references status information; inspect does not retrieve it"),
        );
    } else {
        b.set_detail(
            CheckId::CredentialStatus,
            CheckState::NotApplicable,
            ReasonCode::StatusNotProvided,
            Some("the credential carries no status reference; this is not evidence that it is unrevoked"),
        );
    }
    b.status = reference;
}

pub(crate) const NOT_ANCHORED_DETAIL: &str = "the signature verifies with the key of the embedded certificate, but its chain reaches none of the configured trust anchors";

/// Audiences stated by a holder proof: one string, or an array of strings.
/// Anything else states no usable audience.
pub(crate) fn audiences(value: Option<&serde_json::Value>) -> Vec<&str> {
    match value {
        Some(serde_json::Value::String(one)) => vec![one.as_str()],
        Some(serde_json::Value::Array(many)) => {
            many.iter().map(serde_json::Value::as_str).collect::<Option<Vec<_>>>().unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

/// Session values found in a holder proof.
pub(crate) struct PresentedBinding<'a> {
    pub nonce: Option<&'a str>,
    pub audiences: Vec<&'a str>,
    /// When the proof says it was created.
    pub created: Option<i64>,
}

/// Record `presentation_binding` for a holder proof that verified, by
/// comparing what it is bound to with what the caller expected.
pub(crate) fn record_presentation_binding(ctx: &Ctx<'_>, b: &mut ReportBuilder, presented: &PresentedBinding<'_>) {
    let id = CheckId::PresentationBinding;
    let Some(expected) = ctx.options.presentation.as_ref().filter(|p| p.expects_binding()) else {
        b.set_detail(
            id,
            CheckState::Unknown,
            ReasonCode::PresentationContextRequired,
            Some("nonce and audience can only be checked against the presentation request; supply the expected values"),
        );
        return;
    };
    if expected.nonce.as_deref().is_some_and(|nonce| presented.nonce != Some(nonce)) {
        b.set_detail(
            id,
            CheckState::Failed,
            ReasonCode::NonceMismatch,
            Some("the holder proof is not bound to the expected nonce"),
        );
        return;
    }
    if expected.audience.as_deref().is_some_and(|audience| !presented.audiences.contains(&audience)) {
        b.set_detail(
            id,
            CheckState::Failed,
            ReasonCode::AudienceMismatch,
            Some("the holder proof is not addressed to the expected audience"),
        );
        return;
    }
    let now = ctx.options.now;
    let skew = i64::from(ctx.options.clock_skew_secs);
    let time_problem = match (presented.created, expected.max_age_secs) {
        (Some(created), _) if created > now.saturating_add(skew) => Some("the holder proof is dated in the future"),
        (Some(created), Some(max_age)) if created < now.saturating_sub(skew).saturating_sub(i64::from(max_age)) => {
            Some("the holder proof is older than the allowed age")
        }
        (None, Some(_)) => Some("the holder proof states no creation time, so its age cannot be bounded"),
        _ => None,
    };
    if let Some(detail) = time_problem {
        b.set_detail(id, CheckState::Failed, ReasonCode::PresentationProofTimeInvalid, Some(detail));
        return;
    }
    match (&expected.nonce, &expected.audience) {
        (Some(_), Some(_)) => b.set_detail(
            id,
            CheckState::Passed,
            ReasonCode::PresentationBindingValid,
            Some("the holder proof is bound to the expected nonce and audience"),
        ),
        (None, None) => b.set_detail(
            id,
            CheckState::Unknown,
            ReasonCode::PresentationContextRequired,
            Some("the proof is recent enough, but no expected nonce and audience were supplied"),
        ),
        (Some(_), None) => b.set_detail(
            id,
            CheckState::Unknown,
            ReasonCode::PresentationContextRequired,
            Some("the nonce matches, but no expected audience was supplied; the proof may have been made for another verifier"),
        ),
        _ => b.set_detail(
            id,
            CheckState::Unknown,
            ReasonCode::PresentationContextRequired,
            Some("the audience matches, but no expected nonce was supplied; the proof may be a replay"),
        ),
    }
}
