//! SD-JWT (RFC 9901) and SD-JWT VC (`dc+sd-jwt`, draft-ietf-oauth-sd-jwt-vc-22).

use super::common;
use crate::b64;
use crate::crypto::HashAlgorithm;
use crate::error::{Fail, PResult};
use crate::inspect::Ctx;
use crate::jose::jwk::{self, JwkError};
use crate::jose::jws::{self, Algorithm, Jws};
use crate::json;
use crate::keys::{self, Outcome, ResolvedKey};
use crate::report::{
    CheckId, CheckState, Claim, IssuerInfo, KeySource, NameSource, ReasonCode, ReportBuilder, Validity,
};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

pub(crate) const FORMAT: &str = "dc+sd-jwt";
/// The SD-JWT VC revision this adapter implements.
pub(crate) const PROFILE: &str = "sd-jwt-vc-draft-22";

/// Hard cap on recursion while expanding disclosures, independent of the
/// JSON depth limit, so that chained disclosures cannot exhaust the stack.
const MAX_EXPANSION_DEPTH: usize = 64;

/// Registered claims an SD-JWT VC must not make selectively disclosable
/// (draft-22 section 2.2.2.3).
const NON_DISCLOSABLE: [&str; 8] = ["iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status"];

/// Claims reported elsewhere in the report rather than as credential claims.
const STRUCTURAL: [&str; 9] = ["iss", "iat", "nbf", "exp", "cnf", "vct", "vct#integrity", "status", "_sd_alg"];

pub(crate) struct Parts<'a> {
    pub jwt: &'a str,
    pub disclosures: Vec<&'a str>,
    pub kb_jwt: Option<&'a str>,
    /// Everything up to and including the last `~`: the `sd_hash` input.
    pub sd_jwt: &'a str,
}

/// Split `<JWT>~<D1>~...~<Dn>~[<KB-JWT>]` (RFC 9901 section 4).
pub(crate) fn split(text: &str) -> PResult<Parts<'_>> {
    let malformed = |detail: &str| Fail::malformed(ReasonCode::MalformedSdJwt, detail);
    let last = text.rfind('~').ok_or_else(|| malformed("an SD-JWT contains at least one '~'"))?;
    let sd_jwt = &text[..=last];
    let tail = &text[last + 1..];
    let mut segments = text[..last].split('~');
    let jwt = segments.next().unwrap_or_default();
    if jwt.is_empty() {
        return Err(malformed("the issuer-signed JWT is empty"));
    }
    let disclosures: Vec<&str> = segments.collect();
    if disclosures.iter().any(|d| d.is_empty()) {
        return Err(malformed("empty disclosure"));
    }
    Ok(Parts { jwt, disclosures, kb_jwt: (!tail.is_empty()).then_some(tail), sd_jwt })
}

struct Disclosure {
    /// `Some` for object properties, `None` for array elements.
    name: Option<String>,
    value: Value,
}

struct Expansion {
    by_digest: HashMap<String, Disclosure>,
    seen_digests: HashSet<String>,
    used: HashSet<String>,
}

fn integrity_fail(code: ReasonCode, detail: &str) -> Fail {
    Fail::malformed(code, detail)
}

pub(crate) fn hash_algorithm(payload: &Map<String, Value>) -> PResult<HashAlgorithm> {
    match payload.get("_sd_alg") {
        None => Ok(HashAlgorithm::Sha256),
        Some(Value::String(name)) => match name.as_str() {
            "sha-256" => Ok(HashAlgorithm::Sha256),
            "sha-384" => Ok(HashAlgorithm::Sha384),
            "sha-512" => Ok(HashAlgorithm::Sha512),
            _ => Err(Fail::unsupported(ReasonCode::UnsupportedSdAlg, "_sd_alg names an unsupported hash algorithm")),
        },
        Some(_) => Err(Fail::malformed(ReasonCode::MalformedSdJwt, "_sd_alg is not a string")),
    }
}

fn parse_disclosures(disclosures: &[&str], hash: HashAlgorithm, ctx: &Ctx<'_>) -> PResult<HashMap<String, Disclosure>> {
    let malformed = |detail: &str| integrity_fail(ReasonCode::MalformedDisclosure, detail);
    let mut by_digest = HashMap::with_capacity(disclosures.len());
    for encoded in disclosures {
        let bytes = b64::url_decode(encoded).map_err(|_| malformed("a disclosure is not base64url"))?;
        let value = json::parse(&bytes, ctx.options.limits.max_depth).map_err(|e| match e.code {
            ReasonCode::JsonDuplicateKey | ReasonCode::NestingTooDeep => e,
            _ => malformed("a disclosure is not JSON"),
        })?;
        let Value::Array(mut items) = value else {
            return Err(malformed("a disclosure is not a JSON array"));
        };
        let disclosure = match items.len() {
            2 if items[0].is_string() => Disclosure { name: None, value: items.pop().unwrap() },
            3 if items[0].is_string() && items[1].is_string() => {
                let value = items.pop().unwrap();
                let Some(Value::String(name)) = items.pop() else { unreachable!() };
                Disclosure { name: Some(name), value }
            }
            _ => return Err(malformed("a disclosure is not [salt, name, value] or [salt, value]")),
        };
        // The digest covers the disclosure exactly as transmitted (section 4.2.3).
        let digest = b64::url_encode(&ctx.crypto.digest(hash, encoded.as_bytes()));
        if by_digest.insert(digest, disclosure).is_some() {
            return Err(integrity_fail(ReasonCode::DuplicateDisclosure, "the same disclosure is present twice"));
        }
    }
    Ok(by_digest)
}

impl Expansion {
    fn note_digest(&mut self, digest: &str) -> PResult<()> {
        if !self.seen_digests.insert(digest.to_string()) {
            return Err(integrity_fail(ReasonCode::DuplicateDigest, "a digest occurs more than once in the payload"));
        }
        Ok(())
    }

    /// RFC 9901 section 7.1 step 3 for one object. Returns each member with a
    /// flag telling whether it (or something inside it) was selectively disclosed.
    fn object(&mut self, map: Map<String, Value>, depth: usize) -> PResult<Vec<(String, Value, bool)>> {
        if depth > MAX_EXPANSION_DEPTH {
            return Err(Fail::malformed(ReasonCode::NestingTooDeep, "disclosures are nested too deeply"));
        }
        let mut out: Vec<(String, Value, bool)> = Vec::with_capacity(map.len());
        let mut names: HashSet<String> = HashSet::with_capacity(map.len());
        let mut sd_digests: Option<Vec<String>> = None;
        for (name, value) in map {
            if name == "_sd" {
                let Value::Array(items) = value else {
                    return Err(Fail::malformed(ReasonCode::MalformedSdJwt, "_sd is not an array"));
                };
                let mut digests = Vec::with_capacity(items.len());
                for item in items {
                    let Value::String(digest) = item else {
                        return Err(Fail::malformed(ReasonCode::MalformedSdJwt, "_sd contains a non-string"));
                    };
                    digests.push(digest);
                }
                sd_digests = Some(digests);
                continue;
            }
            if name == "..." {
                return Err(Fail::malformed(ReasonCode::MalformedSdJwt, "\"...\" used outside an array element"));
            }
            let (value, sd) = self.value(value, depth + 1)?;
            names.insert(name.clone());
            out.push((name, value, sd));
        }
        for digest in sd_digests.unwrap_or_default() {
            self.note_digest(&digest)?;
            let Some(disclosure) = self.by_digest.get(&digest) else {
                continue; // Undisclosed claim or decoy digest.
            };
            let Some(name) = disclosure.name.clone() else {
                return Err(integrity_fail(
                    ReasonCode::MalformedDisclosure,
                    "an array-element disclosure is referenced from an object",
                ));
            };
            if name == "_sd" || name == "..." {
                return Err(integrity_fail(ReasonCode::MalformedDisclosure, "a disclosure uses a reserved claim name"));
            }
            if !names.insert(name.clone()) {
                return Err(integrity_fail(
                    ReasonCode::DisclosureClaimConflict,
                    "a disclosure would overwrite a claim that already exists at the same level",
                ));
            }
            let value = disclosure.value.clone();
            self.used.insert(digest);
            let (value, _) = self.value(value, depth + 1)?;
            out.push((name, value, true));
        }
        Ok(out)
    }

    fn value(&mut self, value: Value, depth: usize) -> PResult<(Value, bool)> {
        if depth > MAX_EXPANSION_DEPTH {
            return Err(Fail::malformed(ReasonCode::NestingTooDeep, "disclosures are nested too deeply"));
        }
        match value {
            Value::Object(map) => {
                let members = self.object(map, depth)?;
                let sd = members.iter().any(|(_, _, sd)| *sd);
                Ok((Value::Object(members.into_iter().map(|(k, v, _)| (k, v)).collect()), sd))
            }
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                let mut any_sd = false;
                for item in items {
                    let placeholder = match &item {
                        Value::Object(m) if m.len() == 1 => m.get("...").and_then(Value::as_str).map(str::to_string),
                        _ => None,
                    };
                    match placeholder {
                        Some(digest) => {
                            self.note_digest(&digest)?;
                            let Some(disclosure) = self.by_digest.get(&digest) else {
                                continue; // Not disclosed: the element is removed.
                            };
                            if disclosure.name.is_some() {
                                return Err(integrity_fail(
                                    ReasonCode::MalformedDisclosure,
                                    "an object-property disclosure is referenced from an array",
                                ));
                            }
                            let value = disclosure.value.clone();
                            self.used.insert(digest);
                            let (value, _) = self.value(value, depth + 1)?;
                            out.push(value);
                            any_sd = true;
                        }
                        None => {
                            let (value, sd) = self.value(item, depth + 1)?;
                            any_sd |= sd;
                            out.push(value);
                        }
                    }
                }
                Ok((Value::Array(out), any_sd))
            }
            other => Ok((other, false)),
        }
    }
}

/// Produce the processed SD-JWT payload: every top-level claim with a flag
/// for selective disclosure. `_sd` and `_sd_alg` are removed.
pub(crate) fn process_payload(
    payload: &Map<String, Value>,
    disclosures: &[&str],
    hash: HashAlgorithm,
    ctx: &Ctx<'_>,
) -> PResult<Vec<(String, Value, bool)>> {
    let by_digest = parse_disclosures(disclosures, hash, ctx)?;
    let total = by_digest.len();
    let mut expansion = Expansion { by_digest, seen_digests: HashSet::new(), used: HashSet::new() };
    let mut root = payload.clone();
    root.remove("_sd_alg");
    let members = expansion.object(root, 0)?;
    if expansion.used.len() != total {
        return Err(integrity_fail(
            ReasonCode::UnreferencedDisclosure,
            "a disclosure is not referenced by any digest in the signed payload",
        ));
    }
    Ok(members)
}

/// Outcome of Key Binding JWT verification.
pub(crate) struct KbResult {
    pub state: CheckState,
    pub code: ReasonCode,
    pub detail: &'static str,
    /// `nonce`, `aud` and `iat` of a Key Binding JWT that verified.
    pub binding: Option<(String, String, Option<i64>)>,
}

pub(crate) fn verify_key_binding(
    kb: &str,
    cnf: Option<&Value>,
    sd_jwt: &str,
    hash: HashAlgorithm,
    ctx: &Ctx<'_>,
) -> KbResult {
    let fail = |code, detail| KbResult { state: CheckState::Failed, code, detail, binding: None };
    let unknown = |code, detail| KbResult { state: CheckState::Unknown, code, detail, binding: None };

    let jws: Jws<'_> = match jws::parse_compact(kb, &ctx.options.limits) {
        Ok(jws) => jws,
        Err(_) => return fail(ReasonCode::HolderProofMalformed, "the Key Binding JWT is not a valid compact JWS"),
    };
    if jws.typ().as_deref() != Some("kb+jwt") {
        return fail(ReasonCode::HolderProofMalformed, "the Key Binding JWT typ is not kb+jwt");
    }
    let alg = match &jws.algorithm {
        Algorithm::Supported(alg) => *alg,
        Algorithm::NotAllowed(_) => return fail(ReasonCode::AlgorithmNotAllowed, "the Key Binding JWT is not signed"),
        Algorithm::Unsupported(_) => {
            return unknown(ReasonCode::AlgorithmUnsupported, "the Key Binding JWT algorithm is not supported")
        }
    };
    let Ok(payload) = jws.payload_object(&ctx.options.limits) else {
        return fail(ReasonCode::HolderProofMalformed, "the Key Binding JWT payload is not a JSON object");
    };
    let well_formed = jws::numeric_date(&payload, "iat").is_ok_and(|v| v.is_some())
        && payload.get("aud").is_some_and(Value::is_string)
        && payload.get("nonce").is_some_and(Value::is_string)
        && payload.get("sd_hash").is_some_and(Value::is_string);
    if !well_formed {
        return fail(ReasonCode::HolderProofMalformed, "the Key Binding JWT lacks iat, aud, nonce or sd_hash");
    }
    let Some(cnf) = cnf else {
        return fail(ReasonCode::HolderKeyMissing, "a Key Binding JWT is present but the credential has no cnf claim");
    };
    let Some(cnf_jwk) = cnf.get("jwk") else {
        return unknown(
            ReasonCode::HolderKeyNotAvailable,
            "the cnf claim does not carry a jwk; other confirmation methods are not resolved offline",
        );
    };
    let key = match jwk::parse_public_jwk(cnf_jwk) {
        Ok(parsed) => parsed,
        Err(JwkError::Unsupported) => {
            return unknown(ReasonCode::KeyTypeUnsupported, "the holder key type is not supported")
        }
        Err(JwkError::Malformed) => return fail(ReasonCode::KeyInvalid, "the cnf jwk is malformed"),
    };
    let candidate = ResolvedKey {
        key: key.key,
        alg: key.alg,
        source: KeySource::CallerSupplied,
        bound_to_issuer: true,
        certificate: None,
        origin: None,
        authority_key_ids: Vec::new(),
    };
    match keys::verify_any(ctx.crypto, alg, &[candidate], jws.signing_input, &jws.signature) {
        Outcome::Valid(_) => {}
        Outcome::KeyMismatch => {
            return fail(
                ReasonCode::KeyAlgorithmMismatch,
                "the holder key does not match the Key Binding JWT algorithm",
            )
        }
        Outcome::AlgorithmUnsupported => {
            return unknown(ReasonCode::AlgorithmUnsupported, "the Key Binding JWT algorithm is not supported")
        }
        Outcome::Invalid | Outcome::NoKey => {
            return fail(ReasonCode::HolderProofInvalid, "the Key Binding JWT signature does not verify")
        }
    }
    let expected = b64::url_encode(&ctx.crypto.digest(hash, sd_jwt.as_bytes()));
    if payload.get("sd_hash").and_then(Value::as_str) != Some(expected.as_str()) {
        return fail(ReasonCode::SdHashMismatch, "sd_hash does not match the presented SD-JWT");
    }
    let text = |name: &str| payload.get(name).and_then(Value::as_str).unwrap_or_default().to_string();
    KbResult {
        state: CheckState::Passed,
        code: ReasonCode::HolderProofValid,
        detail: "the Key Binding JWT is signed by the cnf key and bound to this SD-JWT",
        binding: Some((text("nonce"), text("aud"), jws::numeric_date(&payload, "iat").ok().flatten())),
    }
}

pub(crate) fn inspect(text: &str, ctx: &Ctx<'_>, b: &mut ReportBuilder) -> PResult<()> {
    let limits = &ctx.options.limits;
    let parts = split(text)?;
    if parts.disclosures.len() > limits.max_disclosures {
        return Err(Fail::malformed(ReasonCode::LimitExceeded, "too many disclosures"));
    }
    let jws = jws::parse_compact(parts.jwt, limits)?;
    match jws.typ().as_deref() {
        Some("dc+sd-jwt") => {}
        Some("vc+sd-jwt") => {
            return Err(Fail::unsupported(
                ReasonCode::UnsupportedLegacyVcSdJwt,
                "typ vc+sd-jwt (superseded SD-JWT VC drafts, or W3C VC-JOSE-COSE) is not processed as dc+sd-jwt",
            ))
        }
        _ => {
            return Err(Fail::unsupported(
                ReasonCode::UnsupportedTyp,
                "the SD-JWT typ is not dc+sd-jwt; generic SD-JWTs are not credentials",
            ))
        }
    }
    b.format(FORMAT, PROFILE);

    let payload = jws.payload_object(limits)?;
    let hash = hash_algorithm(&payload)?;
    let vct = match payload.get("vct") {
        Some(Value::String(vct)) if !vct.is_empty() => vct.clone(),
        _ => return Err(Fail::malformed(ReasonCode::MalformedCredential, "an SD-JWT VC requires a string vct claim")),
    };
    let issuer = match payload.get("iss") {
        None => None,
        Some(Value::String(iss)) => Some(iss.clone()),
        Some(_) => return Err(Fail::malformed(ReasonCode::MalformedCredential, "iss is not a string")),
    };
    b.set(CheckId::Format, CheckState::Passed, ReasonCode::FormatRecognized);
    b.report.credential_types = vec![vct];
    b.report.issuer = issuer.as_ref().map(|id| IssuerInfo {
        id: Some(id.clone()),
        display_name: None,
        name_source: NameSource::SelfAsserted,
    });

    // Issuer signature.
    let sig = common::record_jws_issuer_signature(ctx, b, &jws, issuer.as_deref());

    // Disclosures.
    let processed = process_payload(&payload, &parts.disclosures, hash, ctx).and_then(|members| {
        match members.iter().find(|(name, _, sd)| *sd && NON_DISCLOSABLE.contains(&name.as_str())) {
            Some(_) => Err(integrity_fail(
                ReasonCode::DisclosureForbiddenClaim,
                "a claim that SD-JWT VC forbids to be selectively disclosable arrived through a disclosure",
            )),
            None => Ok(members),
        }
    });
    match &processed {
        Ok(_) => common::record_integrity(b, sig, ReasonCode::DisclosuresValid),
        Err(fail) => {
            b.set_detail(CheckId::DisclosedClaimsIntegrity, CheckState::Failed, fail.code, Some(fail.detail.clone()))
        }
    }

    // Validity: nbf and exp are never selectively disclosable, so the signed
    // payload is authoritative. iat may arrive through a disclosure.
    let disclosed_iat: Map<String, Value> = match &processed {
        Ok(members) => {
            members.iter().filter(|(name, _, _)| name == "iat").map(|(n, v, _)| (n.clone(), v.clone())).collect()
        }
        Err(_) => Map::new(),
    };
    let iat = jws::numeric_date(if payload.contains_key("iat") { &payload } else { &disclosed_iat }, "iat");
    let nbf = jws::numeric_date(&payload, "nbf");
    let exp = jws::numeric_date(&payload, "exp");
    let malformed = iat.is_err() || nbf.is_err() || exp.is_err();
    common::record_time(
        ctx,
        b,
        Validity { issued_at: iat.unwrap_or(None), not_before: nbf.unwrap_or(None), expires_at: exp.unwrap_or(None) },
        malformed,
    );

    common::record_status(b, payload.get("status").map(crate::status::StatusRef::from_token_claim));

    // Holder binding.
    let cnf = payload.get("cnf");
    match parts.kb_jwt {
        Some(kb) => {
            let mut result = verify_key_binding(kb, cnf, parts.sd_jwt, hash, ctx);
            // `cnf` is only as trustworthy as the issuer signature covering it.
            if result.state == CheckState::Passed && sig != common::SigState::Verified {
                result = KbResult {
                    state: CheckState::Unknown,
                    code: ReasonCode::HolderKeyNotAuthenticated,
                    detail: "the Key Binding JWT verifies with the cnf key, but the issuer signature that vouches for that key was not verified",
                    binding: None,
                };
            }
            b.set_detail(CheckId::HolderBinding, result.state, result.code, Some(result.detail));
            if let (CheckState::Passed, Some((nonce, audience, created))) = (result.state, &result.binding) {
                let presented =
                    common::PresentedBinding { nonce: Some(nonce), audiences: vec![audience], created: *created };
                common::record_presentation_binding(ctx, b, &presented);
            }
        }
        None => {
            b.set(CheckId::PresentationBinding, CheckState::NotApplicable, ReasonCode::NoPresentation);
            if cnf.is_some() {
                b.set_detail(
                    CheckId::HolderBinding,
                    CheckState::Unknown,
                    ReasonCode::HolderProofNotPresented,
                    Some("the credential is bound to a holder key, but no Key Binding JWT was presented"),
                );
            } else {
                b.set(CheckId::HolderBinding, CheckState::NotApplicable, ReasonCode::NoHolderBinding);
            }
        }
    }

    if let Ok(members) = processed {
        let integrity = sig.integrity();
        b.report.claims = members
            .into_iter()
            .filter(|(name, _, _)| !STRUCTURAL.contains(&name.as_str()))
            .map(|(id, value, selectively_disclosed)| Claim {
                id,
                value,
                disclosed: true,
                selectively_disclosed,
                integrity,
            })
            .collect();
    }
    Ok(())
}
