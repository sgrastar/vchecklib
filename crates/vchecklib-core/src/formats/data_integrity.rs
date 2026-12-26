//! W3C credentials and presentations in JSON form, secured with a Data
//! Integrity proof. Exactly one cryptosuite is implemented: `eddsa-jcs-2022`
//! (W3C "Data Integrity EdDSA Cryptosuites v1.0", section 3.3). Anything
//! else is reported as unsupported; RDF canonicalization is not approximated.

use super::common::{self, SigState};
use super::w3c_model;
use crate::crypto::{HashAlgorithm, SignatureAlgorithm};
use crate::did;
use crate::error::{Fail, PResult};
use crate::inspect::Ctx;
use crate::jcs;
use crate::json;
use crate::keys::{self, Candidates, Outcome};
use crate::report::{CheckId, CheckState, Claim, ClaimIntegrity, IssuerInfo, NameSource, ReasonCode, ReportBuilder};
use crate::time;
use serde_json::{Map, Value};

pub(crate) const FORMAT_VC: &str = "ldp_vc";
pub(crate) const FORMAT_VP: &str = "ldp_vp";
pub(crate) const PROFILE: &str = "w3c-di-eddsa-jcs-2022";
pub(crate) const PROFILE_UNSECURED: &str = "w3c-vcdm-unsecured";
const CRYPTOSUITE: &str = "eddsa-jcs-2022";

/// The single proof attached to a document, if any.
fn single_proof(doc: &Map<String, Value>) -> PResult<Option<&Map<String, Value>>> {
    match doc.get("proof") {
        None => Ok(None),
        Some(Value::Object(proof)) => Ok(Some(proof)),
        Some(Value::Array(proofs)) => match proofs.as_slice() {
            [] => Ok(None),
            [Value::Object(proof)] => Ok(Some(proof)),
            [_] => Err(Fail::malformed(ReasonCode::MalformedProof, "proof is not an object")),
            _ => Err(Fail::unsupported(
                ReasonCode::UnsupportedMultipleProofs,
                "proof sets and proof chains are not supported",
            )),
        },
        Some(_) => Err(Fail::malformed(ReasonCode::MalformedProof, "proof is not an object")),
    }
}

/// Reject proof types and cryptosuites this build does not implement.
fn require_supported_suite(proof: &Map<String, Value>) -> PResult<()> {
    if proof.get("type").and_then(Value::as_str) != Some("DataIntegrityProof") {
        return Err(Fail::unsupported(
            ReasonCode::UnsupportedProofType,
            "only DataIntegrityProof is supported; legacy signature suites are not",
        ));
    }
    if proof.get("cryptosuite").and_then(Value::as_str) != Some(CRYPTOSUITE) {
        return Err(Fail::unsupported(
            ReasonCode::UnsupportedCryptosuite,
            "the proof cryptosuite is not eddsa-jcs-2022",
        ));
    }
    Ok(())
}

fn context_list(value: &Value) -> Vec<&Value> {
    match value {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    }
}

struct ProofResult {
    state: CheckState,
    code: ReasonCode,
    detail: &'static str,
    key: Option<keys::ResolvedKey>,
    /// Proof `expires`, when stated.
    expires: Option<i64>,
}

/// Verify an `eddsa-jcs-2022` proof (section 3.3.2). `controller` is the
/// identifier the verification method is expected to belong to.
fn verify_proof(
    doc: &Map<String, Value>,
    proof: &Map<String, Value>,
    expected_purpose: &str,
    controller: Option<&str>,
    ctx: &Ctx<'_>,
) -> ProofResult {
    let done = |state, code, detail| ProofResult { state, code, detail, key: None, expires: None };
    let failed = |code, detail| done(CheckState::Failed, code, detail);

    let signature = match proof.get("proofValue").and_then(Value::as_str).and_then(did::multibase_decode) {
        Some(bytes) if bytes.len() == 64 => bytes,
        _ => return failed(ReasonCode::MalformedProof, "proofValue is not a base58btc multibase Ed25519 signature"),
    };
    let Some(method) = proof.get("verificationMethod").and_then(Value::as_str) else {
        return failed(ReasonCode::MalformedProof, "verificationMethod is missing");
    };
    if proof.get("proofPurpose").and_then(Value::as_str) != Some(expected_purpose) {
        return failed(ReasonCode::ProofPurposeMismatch, "proofPurpose is not the one required for this document");
    }
    let mut expires = None;
    for (name, slot) in [("created", None), ("expires", Some(&mut expires))] {
        match proof.get(name) {
            None => {}
            Some(Value::String(s)) => match time::parse_rfc3339(s) {
                Some(t) => {
                    if let Some(slot) = slot {
                        *slot = Some(t);
                    }
                }
                None => return failed(ReasonCode::MalformedProof, "created / expires is not a valid dateTime"),
            },
            Some(_) => return failed(ReasonCode::MalformedProof, "created / expires is not a string"),
        }
    }

    // Steps 1-2: the unsecured document and the proof options.
    let mut unsecured = doc.clone();
    unsecured.remove("proof");
    let mut options = proof.clone();
    options.remove("proofValue");

    // Step 4: a proof-level @context must be a prefix of the document's.
    if let Some(proof_context) = options.get("@context") {
        let expected = context_list(proof_context);
        let actual = doc.get("@context").map(context_list).unwrap_or_default();
        if actual.len() < expected.len() || actual.iter().zip(&expected).any(|(a, e)| a != e) {
            return failed(
                ReasonCode::ProofContextMismatch,
                "the document @context does not start with the proof @context",
            );
        }
        unsecured.insert("@context".to_string(), proof_context.clone());
    }

    // Steps 5-7: canonicalize both with JCS, hash, and concatenate
    // (proof configuration hash first).
    let (Some(canonical_doc), Some(canonical_options)) =
        (jcs::canonicalize(&Value::Object(unsecured)), jcs::canonicalize(&Value::Object(options)))
    else {
        return failed(
            ReasonCode::MalformedProof,
            "the document cannot be canonicalized: it contains an integer beyond the exact range of a double (2^53)",
        );
    };
    let mut hash_data = ctx.crypto.digest(HashAlgorithm::Sha256, canonical_options.as_bytes());
    hash_data.extend(ctx.crypto.digest(HashAlgorithm::Sha256, canonical_doc.as_bytes()));

    let mut candidates =
        Candidates { keys: keys::known(&ctx.options.known_keys, Some(method), controller), problems: Vec::new() };
    keys::from_did_url(method, controller, &ctx.options.limits, &mut candidates);

    match keys::verify_any(ctx.crypto, SignatureAlgorithm::Ed25519, &candidates.keys, &hash_data, &signature) {
        Outcome::Valid(key) => {
            let (state, code, detail) = if key.bound_to_issuer {
                (CheckState::Passed, ReasonCode::SignatureValid, "the Data Integrity proof verifies")
            } else {
                (
                    CheckState::Unknown,
                    ReasonCode::SignatureValidKeyNotBoundToIssuer,
                    "the proof verifies, but the verification method is not shown to belong to the stated controller",
                )
            };
            ProofResult { state, code, detail, key: Some(key), expires }
        }
        Outcome::Invalid => failed(ReasonCode::SignatureInvalid, "the Data Integrity proof does not verify"),
        Outcome::KeyMismatch => {
            failed(ReasonCode::KeyAlgorithmMismatch, "the verification method is not an Ed25519 key")
        }
        Outcome::AlgorithmUnsupported => done(
            CheckState::Unknown,
            ReasonCode::AlgorithmUnsupported,
            "the crypto provider does not implement Ed25519",
        ),
        Outcome::NoKey => match candidates.problems.first() {
            Some(problem) => done(
                if problem.code == ReasonCode::KeyTypeUnsupported { CheckState::Unknown } else { CheckState::Failed },
                problem.code,
                "the verification method encodes a key that cannot be used",
            ),
            None => done(
                CheckState::Unknown,
                ReasonCode::KeyNotAvailable,
                "the verification method cannot be resolved offline; supply the key as a known key",
            ),
        },
    }
}

fn credential(doc: &Map<String, Value>, ctx: &Ctx<'_>, b: &mut ReportBuilder) -> PResult<()> {
    let proof = single_proof(doc)?;
    b.format(FORMAT_VC, if proof.is_some() { PROFILE } else { PROFILE_UNSECURED });
    if let Some(proof) = proof {
        require_supported_suite(proof)?;
    }
    let view = w3c_model::read_credential(doc, true)?;
    let issuer = view.issuer_id.clone().expect("issuer is required");

    b.set(CheckId::Format, CheckState::Passed, ReasonCode::FormatRecognized);
    b.report.credential_types = view.types;
    b.report.issuer = Some(IssuerInfo {
        id: Some(issuer.clone()),
        display_name: view.issuer_name,
        name_source: NameSource::SelfAsserted,
    });

    let mut validity = view.validity;
    let integrity = match proof {
        None => {
            b.set_detail(
                CheckId::IssuerSignature,
                CheckState::Failed,
                ReasonCode::SignatureMissing,
                Some("the document carries no proof; it is not a secured credential"),
            );
            b.set_detail(
                CheckId::DisclosedClaimsIntegrity,
                CheckState::Failed,
                ReasonCode::SignatureMissing,
                Some("nothing protects the claims"),
            );
            ClaimIntegrity::Failed
        }
        Some(proof) => {
            let result = verify_proof(doc, proof, "assertionMethod", Some(&issuer), ctx);
            b.report.signature.algorithm = Some(CRYPTOSUITE.to_string());
            b.report.signature.key_id =
                proof.get("verificationMethod").and_then(Value::as_str).map(|m| common::clip(m, 512));
            b.report.signature.key_source = result.key.as_ref().map(|k| k.source);
            if result.state == CheckState::Passed {
                b.key_origin = result.key.as_ref().and_then(|k| k.origin.map(|origin| (k.source, origin)));
            }
            b.set_detail(CheckId::IssuerSignature, result.state, result.code, Some(result.detail));
            if let Some(expires) = result.expires {
                validity.expires_at = Some(validity.expires_at.map_or(expires, |e| e.min(expires)));
            }
            let sig = match result.state {
                CheckState::Passed => SigState::Verified,
                CheckState::Failed => SigState::Failed,
                _ => SigState::Unverified,
            };
            common::record_integrity(b, sig, ReasonCode::ClaimsCoveredBySignature);
            sig.integrity()
        }
    };

    common::record_time(ctx, b, validity, view.time_malformed);
    common::record_status(b, view.status);
    b.set(CheckId::PresentationBinding, CheckState::NotApplicable, ReasonCode::NoPresentation);
    b.set_detail(
        CheckId::HolderBinding,
        CheckState::NotApplicable,
        ReasonCode::NoHolderBinding,
        Some("a credential on its own carries no proof of possession; holder binding is established by a presentation"),
    );
    b.report.claims = view
        .claims
        .into_iter()
        .map(|(id, value)| Claim { id, value, disclosed: true, selectively_disclosed: false, integrity })
        .collect();
    Ok(())
}

fn presentation(doc: &Map<String, Value>, ctx: &Ctx<'_>, b: &mut ReportBuilder) -> PResult<()> {
    if ctx.is_embedded() {
        return Err(Fail::unsupported(
            ReasonCode::UnsupportedCredentialProfile,
            "a presentation nested inside a presentation is not supported",
        ));
    }
    let proof = single_proof(doc)?;
    b.format(FORMAT_VP, if proof.is_some() { PROFILE } else { PROFILE_UNSECURED });
    if let Some(proof) = proof {
        require_supported_suite(proof)?;
    }
    w3c_model::data_model(doc)?;
    let holder = w3c_model::id_of(doc.get("holder"))
        .map_err(|_| Fail::malformed(ReasonCode::MalformedCredential, "holder is malformed"))?;
    let embedded = w3c_model::embedded_credentials(doc, ctx)?;

    b.set(CheckId::Format, CheckState::Passed, ReasonCode::FormatRecognized);
    b.report.credential_types = w3c_model::types(doc);
    b.report.embedded = embedded;
    for id in [CheckId::IssuerSignature, CheckId::DisclosedClaimsIntegrity, CheckId::CredentialStatus] {
        b.set_detail(
            id,
            CheckState::NotApplicable,
            ReasonCode::SeeEmbeddedCredentials,
            Some("reported per embedded credential"),
        );
    }
    b.set(CheckId::TimeValidity, CheckState::NotApplicable, ReasonCode::NoValidityInfo);

    match proof {
        None => {
            b.set(CheckId::PresentationBinding, CheckState::NotApplicable, ReasonCode::NoPresentation);
            b.set_detail(
                CheckId::HolderBinding,
                CheckState::Unknown,
                ReasonCode::HolderProofNotPresented,
                Some("the presentation carries no proof"),
            );
        }
        Some(proof) => {
            let result = verify_proof(doc, proof, "authentication", holder.as_deref(), ctx);
            b.report.signature.algorithm = Some(CRYPTOSUITE.to_string());
            b.report.signature.key_id =
                proof.get("verificationMethod").and_then(Value::as_str).map(|m| common::clip(m, 512));
            b.report.signature.key_source = result.key.as_ref().map(|k| k.source);
            let expired = result
                .expires
                .is_some_and(|e| ctx.options.now.saturating_sub(i64::from(ctx.options.clock_skew_secs)) >= e);
            if result.state == CheckState::Passed && expired {
                b.set_detail(
                    CheckId::HolderBinding,
                    CheckState::Failed,
                    ReasonCode::Expired,
                    Some("the presentation proof has expired"),
                );
            } else if result.state == CheckState::Passed {
                b.set_detail(
                    CheckId::HolderBinding,
                    CheckState::Passed,
                    ReasonCode::HolderProofValid,
                    Some("the presentation proof verifies; whether the holder is the subject of each credential is not evaluated by inspect"),
                );
                let presented = common::PresentedBinding {
                    nonce: proof.get("challenge").and_then(Value::as_str),
                    audiences: common::audiences(proof.get("domain")),
                    created: proof.get("created").and_then(Value::as_str).and_then(crate::time::parse_rfc3339),
                };
                common::record_presentation_binding(ctx, b, &presented);
            } else {
                let code = if result.code == ReasonCode::SignatureInvalid {
                    ReasonCode::HolderProofInvalid
                } else if result.code == ReasonCode::KeyNotAvailable {
                    ReasonCode::HolderKeyNotAvailable
                } else {
                    result.code
                };
                b.set_detail(CheckId::HolderBinding, result.state, code, Some(result.detail));
            }
        }
    }
    Ok(())
}

pub(crate) fn inspect(text: &str, ctx: &Ctx<'_>, b: &mut ReportBuilder) -> PResult<()> {
    let value = json::parse(text.as_bytes(), ctx.options.limits.max_depth)?;
    let Value::Object(doc) = value else {
        return Err(Fail::unsupported(ReasonCode::FormatUnrecognized, "the JSON input is not an object"));
    };
    let types = w3c_model::types(&doc);
    if types.iter().any(|t| t == "VerifiablePresentation") {
        presentation(&doc, ctx, b)
    } else if types.iter().any(|t| t == "VerifiableCredential") {
        credential(&doc, ctx, b)
    } else {
        Err(Fail::unsupported(
            ReasonCode::FormatUnrecognized,
            "the JSON object is neither a verifiable credential nor a verifiable presentation",
        ))
    }
}
