//! JWT-secured W3C credentials and presentations:
//!
//! * VC Data Model 1.1 JWT encoding (`vc` / `vp` claims), kept as a separate
//!   legacy profile, and
//! * VC Data Model 2.0 secured with JOSE (`typ: vc+jwt` / `vp+jwt`).

use super::common;
use super::w3c_model::{self, CredentialView, DataModel};
use crate::error::{Fail, PResult};
use crate::inspect::Ctx;
use crate::jose::jws::{self, Algorithm, Jws};
use crate::keys::{self, Outcome};
use crate::report::{CheckId, CheckState, Claim, IssuerInfo, NameSource, ReasonCode, ReportBuilder, Validity};
use serde_json::{Map, Value};

pub(crate) const FORMAT_VC_11: &str = "jwt_vc_json";
pub(crate) const FORMAT_VP_11: &str = "jwt_vp_json";
pub(crate) const FORMAT_VC_20: &str = "vc+jwt";
pub(crate) const FORMAT_VP_20: &str = "vp+jwt";
pub(crate) const PROFILE_11: &str = "w3c-vcdm-1.1-jwt";
pub(crate) const PROFILE_20: &str = "w3c-vcdm-2.0-jose";

fn malformed(detail: &str) -> Fail {
    Fail::malformed(ReasonCode::MalformedCredential, detail)
}

fn string_claim(claims: &Map<String, Value>, name: &str) -> PResult<Option<String>> {
    match claims.get(name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(malformed("a registered JWT claim has the wrong type")),
    }
}

/// JWT `nbf` / `exp` / `iat`, combined with the dates stated in the document.
/// Where both exist, the narrower window applies.
fn jwt_validity(claims: &Map<String, Value>, document: Validity, document_malformed: bool) -> (Validity, bool) {
    let iat = jws::numeric_date(claims, "iat");
    let nbf = jws::numeric_date(claims, "nbf");
    let exp = jws::numeric_date(claims, "exp");
    let malformed = document_malformed || iat.is_err() || nbf.is_err() || exp.is_err();
    let nbf = nbf.unwrap_or(None);
    let exp = exp.unwrap_or(None);
    let validity = Validity {
        issued_at: iat.unwrap_or(None),
        not_before: match (nbf, document.not_before) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        },
        expires_at: match (exp, document.expires_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        },
    };
    (validity, malformed)
}

fn finish_credential(
    ctx: &Ctx<'_>,
    b: &mut ReportBuilder,
    jws: &Jws<'_>,
    claims: &Map<String, Value>,
    view: CredentialView,
    issuer: String,
) {
    b.set(CheckId::Format, CheckState::Passed, ReasonCode::FormatRecognized);
    b.report.credential_types = view.types;
    b.report.issuer = Some(IssuerInfo {
        id: Some(issuer.clone()),
        display_name: view.issuer_name,
        name_source: NameSource::SelfAsserted,
    });
    let sig = common::record_jws_issuer_signature(ctx, b, jws, Some(&issuer));
    common::record_integrity(b, sig, ReasonCode::ClaimsCoveredBySignature);
    let (validity, time_malformed) = jwt_validity(claims, view.validity, view.time_malformed);
    common::record_time(ctx, b, validity, time_malformed);
    // A JWT-secured credential may reference a Token Status List in the JWT
    // claims, a W3C status entry in the credential, or both.
    let token = claims.get("status").map(crate::status::StatusRef::from_token_claim);
    let status = match (token, view.status) {
        (Some(_), Some(_)) => Some(crate::status::StatusRef::Unsupported(
            "the credential references status both as a JWT claim and as credentialStatus",
        )),
        (token, entry) => token.or(entry),
    };
    common::record_status(b, status);
    b.set(CheckId::PresentationBinding, CheckState::NotApplicable, ReasonCode::NoPresentation);
    b.set_detail(
        CheckId::HolderBinding,
        CheckState::NotApplicable,
        ReasonCode::NoHolderBinding,
        Some("a credential on its own carries no proof of possession; holder binding is established by a presentation"),
    );
    let integrity = sig.integrity();
    b.report.claims = view
        .claims
        .into_iter()
        .map(|(id, value)| Claim { id, value, disclosed: true, selectively_disclosed: false, integrity })
        .collect();
}

fn credential_v1(ctx: &Ctx<'_>, b: &mut ReportBuilder, jws: &Jws<'_>, claims: &Map<String, Value>) -> PResult<()> {
    b.format(FORMAT_VC_11, PROFILE_11);
    let Some(Value::Object(vc)) = claims.get("vc") else {
        return Err(malformed("the vc claim is not an object"));
    };
    let view = w3c_model::read_credential(vc, false)?;
    if view.model != DataModel::V1 {
        return Err(Fail::unsupported(
            ReasonCode::UnsupportedCredentialProfile,
            "a VC Data Model 2.0 credential inside the 1.1 \"vc\" claim is not a supported profile",
        ));
    }
    let iss = string_claim(claims, "iss")?;
    let issuer = match (iss, view.issuer_id.clone()) {
        (Some(iss), Some(document)) if iss != document => {
            return Err(Fail::malformed(ReasonCode::IssuerMismatch, "iss and vc.issuer name different issuers"))
        }
        (Some(iss), _) => iss,
        (None, Some(document)) => document,
        (None, None) => return Err(malformed("neither iss nor vc.issuer identifies the issuer")),
    };
    finish_credential(ctx, b, jws, claims, view, issuer);
    Ok(())
}

fn credential_v2(ctx: &Ctx<'_>, b: &mut ReportBuilder, jws: &Jws<'_>, claims: &Map<String, Value>) -> PResult<()> {
    b.format(FORMAT_VC_20, PROFILE_20);
    let view = w3c_model::read_credential(claims, true)?;
    if view.model != DataModel::V2 {
        return Err(Fail::unsupported(
            ReasonCode::UnsupportedCredentialProfile,
            "typ vc+jwt requires a VC Data Model 2.0 credential as the JWT payload",
        ));
    }
    let issuer = view.issuer_id.clone().expect("issuer is required");
    if string_claim(claims, "iss")?.is_some_and(|iss| iss != issuer) {
        return Err(Fail::malformed(ReasonCode::IssuerMismatch, "iss and issuer name different issuers"));
    }
    finish_credential(ctx, b, jws, claims, view, issuer);
    Ok(())
}

fn presentation(
    ctx: &Ctx<'_>,
    b: &mut ReportBuilder,
    jws: &Jws<'_>,
    claims: &Map<String, Value>,
    vp: &Map<String, Value>,
    expected: DataModel,
) -> PResult<()> {
    if ctx.is_embedded() {
        return Err(Fail::unsupported(
            ReasonCode::UnsupportedCredentialProfile,
            "a presentation nested inside a presentation is not supported",
        ));
    }
    if w3c_model::data_model(vp)? != expected {
        return Err(Fail::unsupported(
            ReasonCode::UnsupportedCredentialProfile,
            "the presentation's data model version does not match the way it is secured",
        ));
    }
    let types = w3c_model::types(vp);
    if !types.iter().any(|t| t == "VerifiablePresentation") {
        return Err(malformed("type does not include VerifiablePresentation"));
    }
    let holder_in_vp = w3c_model::id_of(vp.get("holder")).map_err(|_| malformed("holder is malformed"))?;
    let holder = match (string_claim(claims, "iss")?, holder_in_vp) {
        (Some(iss), Some(document)) if iss != document => {
            return Err(Fail::malformed(ReasonCode::HolderMismatch, "iss and holder name different holders"))
        }
        (iss, document) => iss.or(document),
    };
    let embedded = w3c_model::embedded_credentials(vp, ctx)?;

    b.set(CheckId::Format, CheckState::Passed, ReasonCode::FormatRecognized);
    b.report.credential_types = types;
    b.report.embedded = embedded;
    b.report.signature.algorithm = Some(common::clip(jws.algorithm.name(), 32));
    b.report.signature.key_id = jws.kid().map(|k| common::clip(k, 512));
    for id in [CheckId::IssuerSignature, CheckId::DisclosedClaimsIntegrity, CheckId::CredentialStatus] {
        b.set_detail(
            id,
            CheckState::NotApplicable,
            ReasonCode::SeeEmbeddedCredentials,
            Some("reported per embedded credential"),
        );
    }
    let (validity, time_malformed) = jwt_validity(claims, Validity::default(), false);
    common::record_time(ctx, b, validity, time_malformed);

    // The JWS over a presentation is the holder's proof.
    let id = CheckId::HolderBinding;
    let mut proof_valid = false;
    match &jws.algorithm {
        Algorithm::NotAllowed(_) => b.set(id, CheckState::Failed, ReasonCode::AlgorithmNotAllowed),
        Algorithm::Unsupported(_) => b.set(id, CheckState::Unknown, ReasonCode::AlgorithmUnsupported),
        Algorithm::Supported(alg) => {
            let candidates = keys::for_jws(&jws.header, holder.as_deref(), ctx);
            let verified = match candidates.chain_failure() {
                Some(_) => Outcome::NoKey,
                None => keys::verify_any(ctx.crypto, *alg, &candidates.keys, jws.signing_input, &jws.signature),
            };
            match verified {
                Outcome::Valid(key) => {
                    b.report.signature.key_source = Some(key.source);
                    b.report.signature.certificate = key.certificate.clone();
                    if ctx.unanchored(&key) {
                        b.set_detail(
                            id,
                            CheckState::Unknown,
                            ReasonCode::CertificateNotAnchored,
                            Some(common::NOT_ANCHORED_DETAIL),
                        );
                    } else if key.bound_to_issuer {
                        proof_valid = true;
                        b.set_detail(
                            id,
                            CheckState::Passed,
                            ReasonCode::HolderProofValid,
                            Some("the presentation is signed by the holder key; whether the holder is the subject of each credential is not evaluated by inspect"),
                        );
                    } else {
                        b.set_detail(
                            id,
                            CheckState::Unknown,
                            ReasonCode::SignatureValidKeyNotBoundToIssuer,
                            Some("the signature verifies, but the key is not shown to belong to the stated holder"),
                        );
                    }
                }
                Outcome::Invalid => b.set(id, CheckState::Failed, ReasonCode::HolderProofInvalid),
                Outcome::KeyMismatch => b.set(id, CheckState::Failed, ReasonCode::KeyAlgorithmMismatch),
                Outcome::AlgorithmUnsupported => b.set(id, CheckState::Unknown, ReasonCode::AlgorithmUnsupported),
                Outcome::NoKey => match candidates.problems.first() {
                    Some(problem) => {
                        let state = if problem.is_definite() { CheckState::Failed } else { CheckState::Unknown };
                        b.set_detail(id, state, problem.code, Some(problem.detail.clone()));
                    }
                    None => b.set_detail(
                        id,
                        CheckState::Unknown,
                        ReasonCode::HolderKeyNotAvailable,
                        Some("the holder key cannot be determined offline"),
                    ),
                },
            }
        }
    }
    if proof_valid {
        let presented = common::PresentedBinding {
            nonce: claims.get("nonce").and_then(Value::as_str),
            audiences: common::audiences(claims.get("aud")),
            created: jws::numeric_date(claims, "iat").ok().flatten(),
        };
        common::record_presentation_binding(ctx, b, &presented);
    }
    Ok(())
}

pub(crate) fn inspect(text: &str, ctx: &Ctx<'_>, b: &mut ReportBuilder) -> PResult<()> {
    let limits = &ctx.options.limits;
    let jws = jws::parse_compact(text, limits)?;
    let typ = jws.typ();
    if matches!(typ.as_deref(), Some("dc+sd-jwt" | "vc+sd-jwt")) {
        return Err(Fail::malformed(
            ReasonCode::MalformedSdJwt,
            "the token is typed as an SD-JWT but has no '~' separator",
        ));
    }
    let not_a_credential =
        || Fail::unsupported(ReasonCode::JwtNotACredential, "the JWT is not a verifiable credential or presentation");
    let claims = jws.payload_object(limits).map_err(|e| match e.code {
        ReasonCode::JsonDuplicateKey | ReasonCode::NestingTooDeep => e,
        _ => not_a_credential(),
    })?;

    match typ.as_deref() {
        Some("vc+jwt") => credential_v2(ctx, b, &jws, &claims),
        Some("vp+jwt") => {
            b.format(FORMAT_VP_20, PROFILE_20);
            presentation(ctx, b, &jws, &claims, &claims, DataModel::V2)
        }
        _ if !claims.contains_key("vc") && !claims.contains_key("vp") => Err(not_a_credential()),
        // The VC 1.1 JWT encoding uses `typ: JWT` or none. Any other explicit
        // type announces a different kind of token, even if it carries `vc`.
        Some(other) if other != "jwt" => Err(Fail::unsupported(
            ReasonCode::UnsupportedTyp,
            "a JWT with a vc or vp claim has a typ other than JWT, vc+jwt or vp+jwt",
        )),
        _ if claims.contains_key("vc") && claims.contains_key("vp") => {
            Err(malformed("the JWT carries both a vc and a vp claim"))
        }
        _ if claims.contains_key("vc") => credential_v1(ctx, b, &jws, &claims),
        _ => {
            b.format(FORMAT_VP_11, PROFILE_11);
            let Some(Value::Object(vp)) = claims.get("vp") else {
                return Err(malformed("the vp claim is not an object"));
            };
            presentation(ctx, b, &jws, &claims, vp, DataModel::V1)
        }
    }
}
