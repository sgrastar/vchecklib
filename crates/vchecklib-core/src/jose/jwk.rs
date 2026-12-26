//! JWK public-key parsing.

use crate::b64;
use crate::crypto::{PublicKey, SignatureAlgorithm};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JwkError {
    Malformed,
    /// A syntactically valid JWK of a key type or curve this build does not use.
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedJwk {
    pub key: PublicKey,
    pub kid: Option<String>,
    /// The `alg` the key is restricted to, if the JWK declares one.
    pub alg: Option<SignatureAlgorithm>,
}

fn member<'a>(jwk: &'a Value, name: &str) -> Result<&'a str, JwkError> {
    jwk.get(name).and_then(Value::as_str).ok_or(JwkError::Malformed)
}

fn decode(jwk: &Value, name: &str) -> Result<Vec<u8>, JwkError> {
    b64::url_decode(member(jwk, name)?).map_err(|_| JwkError::Malformed)
}

fn strip_leading_zeros(mut bytes: Vec<u8>) -> Vec<u8> {
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    bytes.drain(..zeros);
    bytes
}

/// Parse a public JWK. Private keys, non-signature keys and malformed
/// coordinates are rejected.
pub(crate) fn parse_public_jwk(jwk: &Value) -> Result<ParsedJwk, JwkError> {
    if !jwk.is_object() {
        return Err(JwkError::Malformed);
    }
    // A verifier must never be handed private key material.
    if jwk.get("d").is_some() || jwk.get("k").is_some() {
        return Err(JwkError::Malformed);
    }
    if let Some(usage) = jwk.get("use") {
        if usage.as_str() != Some("sig") {
            return Err(JwkError::Malformed);
        }
    }
    let kid = match jwk.get("kid") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(JwkError::Malformed),
    };
    let key = match member(jwk, "kty")? {
        "EC" => {
            let x = decode(jwk, "x")?;
            let y = decode(jwk, "y")?;
            match member(jwk, "crv")? {
                "P-256" => PublicKey::EcP256 { x, y },
                "P-384" => PublicKey::EcP384 { x, y },
                _ => return Err(JwkError::Unsupported),
            }
        }
        "OKP" => match member(jwk, "crv")? {
            "Ed25519" => PublicKey::Ed25519(decode(jwk, "x")?),
            _ => return Err(JwkError::Unsupported),
        },
        "RSA" => {
            PublicKey::Rsa { n: strip_leading_zeros(decode(jwk, "n")?), e: strip_leading_zeros(decode(jwk, "e")?) }
        }
        _ => return Err(JwkError::Unsupported),
    };
    if !key.is_well_formed() {
        return Err(JwkError::Malformed);
    }
    let alg = match jwk.get("alg") {
        None => None,
        Some(Value::String(name)) => {
            let alg = super::jws::algorithm_from_name(name).ok_or(JwkError::Unsupported)?;
            if !key.supports(alg) {
                return Err(JwkError::Malformed);
            }
            Some(alg)
        }
        Some(_) => return Err(JwkError::Malformed),
    };
    Ok(ParsedJwk { key, kid, alg })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_ec_and_okp() {
        let ec = json!({"kty":"EC","crv":"P-256","kid":"k1",
            "x":"b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ",
            "y":"Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"});
        let parsed = parse_public_jwk(&ec).unwrap();
        assert_eq!(parsed.kid.as_deref(), Some("k1"));
        assert!(parsed.key.supports(SignatureAlgorithm::Es256));
        assert!(!parsed.key.supports(SignatureAlgorithm::Es384));

        let okp = json!({"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"});
        assert!(matches!(parse_public_jwk(&okp).unwrap().key, PublicKey::Ed25519(_)));
    }

    #[test]
    fn rejects_private_wrong_use_and_bad_lengths() {
        let private = json!({"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"AAAA"});
        assert_eq!(parse_public_jwk(&private), Err(JwkError::Malformed));
        let enc = json!({"kty":"OKP","crv":"Ed25519","use":"enc","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"});
        assert_eq!(parse_public_jwk(&enc), Err(JwkError::Malformed));
        let short = json!({"kty":"EC","crv":"P-256","x":"AAAA","y":"AAAA"});
        assert_eq!(parse_public_jwk(&short), Err(JwkError::Malformed));
        let weak_rsa = json!({"kty":"RSA","n":"AQAB","e":"AQAB"});
        assert_eq!(parse_public_jwk(&weak_rsa), Err(JwkError::Malformed));
        let curve = json!({"kty":"EC","crv":"secp256k1","x":"AAAA","y":"AAAA"});
        assert_eq!(parse_public_jwk(&curve), Err(JwkError::Unsupported));
        let alg_mismatch =
            json!({"kty":"OKP","crv":"Ed25519","alg":"ES256","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"});
        assert_eq!(parse_public_jwk(&alg_mismatch), Err(JwkError::Malformed));
    }
}
