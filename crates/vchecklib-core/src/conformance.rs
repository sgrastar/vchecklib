//! Hooks for running published specification test vectors against the
//! building blocks below the credential formats (plain JWS, generic SD-JWT).
//!
//! Not part of the supported API: hidden from the documentation and free to
//! change in any release.

use crate::crypto::CryptoProvider;
use crate::inspect::{Ctx, InspectOptions};
use crate::jose::jws::{self, Algorithm};
use crate::keys::{self, KnownKey, Outcome};

fn verify_jws(
    token: &str,
    key: &KnownKey,
    crypto: &dyn CryptoProvider,
    options: &InspectOptions,
) -> Result<Vec<u8>, String> {
    let jws = jws::parse_compact(token, &options.limits).map_err(|e| e.code.as_str().to_string())?;
    let Algorithm::Supported(alg) = jws.algorithm else {
        return Err("ALGORITHM_NOT_SUPPORTED".to_string());
    };
    let candidates = keys::known(std::slice::from_ref(key), None, None);
    match keys::verify_any(crypto, alg, &candidates, jws.signing_input, &jws.signature) {
        Outcome::Valid(_) => Ok(jws.payload),
        Outcome::Invalid => Err("SIGNATURE_INVALID".to_string()),
        Outcome::KeyMismatch => Err("KEY_ALGORITHM_MISMATCH".to_string()),
        Outcome::AlgorithmUnsupported | Outcome::NoKey => Err("ALGORITHM_NOT_SUPPORTED".to_string()),
    }
}

/// Verify a compact JWS with one public JWK (RFC 7515 section 5.2) and return its payload.
pub fn jws_verify(token: &str, jwk_json: &str, crypto: &dyn CryptoProvider) -> Result<Vec<u8>, String> {
    let key = KnownKey::from_jwk_json(jwk_json).map_err(|e| e.to_string())?;
    verify_jws(token.trim(), &key, crypto, &InspectOptions::at(0))
}

/// Process an SD-JWT or SD-JWT+KB of any `typ` per RFC 9901 section 7.1 / 7.3
/// and return the Processed SD-JWT Payload. A Key Binding JWT, when present,
/// must verify against the `cnf` key and match `sd_hash`.
#[cfg(feature = "sd-jwt")]
pub fn sd_jwt_process(
    text: &str,
    issuer_jwk_json: &str,
    crypto: &dyn CryptoProvider,
) -> Result<serde_json::Value, String> {
    use crate::formats::sd_jwt;
    use crate::report::CheckState;

    let options = InspectOptions::at(0);
    let ctx = Ctx::new(crypto, &options);
    let code = |e: crate::error::Fail| e.code.as_str().to_string();
    let key = KnownKey::from_jwk_json(issuer_jwk_json).map_err(|e| e.to_string())?;
    let parts = sd_jwt::split(text.trim()).map_err(code)?;
    let payload_bytes = verify_jws(parts.jwt, &key, crypto, &options)?;
    let payload = crate::json::parse_object(&payload_bytes, options.limits.max_depth).map_err(code)?;
    let hash = sd_jwt::hash_algorithm(&payload).map_err(code)?;
    let members = sd_jwt::process_payload(&payload, &parts.disclosures, hash, &ctx).map_err(code)?;
    if let Some(kb) = parts.kb_jwt {
        let result = sd_jwt::verify_key_binding(kb, payload.get("cnf"), parts.sd_jwt, hash, &ctx);
        if result.state != CheckState::Passed {
            return Err(result.code.as_str().to_string());
        }
    }
    Ok(serde_json::Value::Object(members.into_iter().map(|(name, value, _)| (name, value)).collect()))
}
