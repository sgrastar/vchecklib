//! JWS Compact Serialization (RFC 7515).
//!
//! The signing input is always the exact ASCII bytes received
//! (`BASE64URL(header) || '.' || BASE64URL(payload)`); nothing is re-encoded.

use crate::b64;
use crate::crypto::SignatureAlgorithm;
use crate::error::{Fail, PResult};
use crate::json;
use crate::limits::Limits;
use crate::report::ReasonCode;
use serde_json::{Map, Value};

/// Classification of the `alg` header parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Algorithm {
    Supported(SignatureAlgorithm),
    /// `none` and MAC algorithms: never acceptable for a credential.
    NotAllowed(String),
    /// A signature algorithm this build does not implement.
    Unsupported(String),
}

impl Algorithm {
    pub fn name(&self) -> &str {
        match self {
            Algorithm::Supported(a) => a.jose_name(),
            Algorithm::NotAllowed(n) | Algorithm::Unsupported(n) => n,
        }
    }
}

pub(crate) fn algorithm_from_name(name: &str) -> Option<SignatureAlgorithm> {
    Some(match name {
        "ES256" => SignatureAlgorithm::Es256,
        "ES384" => SignatureAlgorithm::Es384,
        "EdDSA" | "Ed25519" => SignatureAlgorithm::Ed25519,
        "RS256" => SignatureAlgorithm::Rs256,
        "PS256" => SignatureAlgorithm::Ps256,
        _ => return None,
    })
}

fn classify(name: &str) -> Algorithm {
    if let Some(alg) = algorithm_from_name(name) {
        return Algorithm::Supported(alg);
    }
    let lower = name.to_ascii_lowercase();
    if lower == "none" || lower.starts_with("hs") || lower == "dir" {
        Algorithm::NotAllowed(name.to_string())
    } else {
        Algorithm::Unsupported(name.to_string())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Jws<'a> {
    pub header: Map<String, Value>,
    pub algorithm: Algorithm,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
    pub signing_input: &'a [u8],
}

impl Jws<'_> {
    /// `typ` normalized per RFC 7515 section 4.1.9: lower-cased, without an
    /// `application/` prefix.
    pub fn typ(&self) -> Option<String> {
        let typ = self.header.get("typ")?.as_str()?.to_ascii_lowercase();
        Some(typ.strip_prefix("application/").map(str::to_string).unwrap_or(typ))
    }

    pub fn kid(&self) -> Option<&str> {
        self.header.get("kid").and_then(Value::as_str)
    }

    pub fn payload_object(&self, limits: &Limits) -> PResult<Map<String, Value>> {
        json::parse_object(&self.payload, limits.max_depth)
    }
}

/// Whether `s` has the outer shape of a compact JWS: three non-empty-header
/// base64url segments.
pub(crate) fn looks_like_compact(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && !parts[0].is_empty()
        && parts.iter().all(|p| p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'))
}

/// Parse a compact JWS. The header must be a JSON object with a string `alg`
/// and no `crit` parameter (no critical extensions are understood).
pub(crate) fn parse_compact<'a>(s: &'a str, limits: &Limits) -> PResult<Jws<'a>> {
    let malformed = |detail: &str| Fail::malformed(ReasonCode::MalformedJws, detail);
    let mut parts = s.split('.');
    let (Some(h), Some(p), Some(sig), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(malformed("a compact JWS has exactly three dot-separated parts"));
    };
    if h.is_empty() {
        return Err(malformed("empty JWS header"));
    }
    let header_bytes = b64::url_decode(h).map_err(|_| malformed("JWS header is not base64url"))?;
    let header = json::parse_object(&header_bytes, limits.max_depth).map_err(|e| match e.code {
        ReasonCode::JsonDuplicateKey | ReasonCode::NestingTooDeep => e,
        _ => malformed("JWS header is not a JSON object"),
    })?;
    let alg_name =
        header.get("alg").and_then(Value::as_str).ok_or_else(|| malformed("JWS header has no string \"alg\""))?;
    if header.contains_key("crit") {
        return Err(Fail::unsupported(
            ReasonCode::UnsupportedCriticalHeader,
            "JWS header uses \"crit\"; no critical extensions are supported",
        ));
    }
    for name in ["typ", "kid", "cty"] {
        if header.get(name).is_some_and(|v| !v.is_string()) {
            return Err(malformed("JWS header parameter has the wrong type"));
        }
    }
    let algorithm = classify(alg_name);
    let payload = b64::url_decode(p).map_err(|_| malformed("JWS payload is not base64url"))?;
    let signature = b64::url_decode(sig).map_err(|_| malformed("JWS signature is not base64url"))?;
    let signing_input = &s.as_bytes()[..h.len() + 1 + p.len()];
    Ok(Jws { header, algorithm, payload, signature, signing_input })
}

/// A JWT NumericDate claim: `None` if absent, `Err` if present but not a
/// whole, representable number of seconds.
pub(crate) fn numeric_date(claims: &Map<String, Value>, name: &str) -> Result<Option<i64>, ()> {
    match claims.get(name) {
        None => Ok(None),
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                Ok(Some(i))
            } else if let Some(f) = n.as_f64() {
                // Fractional NumericDates are legal; truncate toward the past.
                if f.is_finite() && f.abs() < 1.0e15 {
                    Ok(Some(f.floor() as i64))
                } else {
                    Err(())
                }
            } else {
                Err(())
            }
        }
        Some(_) => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(s: &str) -> String {
        crate::b64::url_encode(s.as_bytes())
    }

    #[test]
    fn parses_and_keeps_signing_input() {
        let token = format!("{}.{}.{}", b64(r#"{"alg":"ES256","typ":"application/DC+SD-JWT"}"#), b64("{}"), "AAAA");
        let jws = parse_compact(&token, &Limits::default()).unwrap();
        assert_eq!(jws.algorithm, Algorithm::Supported(SignatureAlgorithm::Es256));
        assert_eq!(jws.typ().as_deref(), Some("dc+sd-jwt"));
        assert_eq!(jws.signing_input, &token.as_bytes()[..token.rfind('.').unwrap()]);
    }

    #[test]
    fn classifies_algorithms() {
        for (alg, not_allowed) in [("none", true), ("None", true), ("HS256", true), ("ES512", false), ("ES256K", false)]
        {
            let token = format!("{}.{}.", b64(&format!(r#"{{"alg":"{alg}"}}"#)), b64("{}"));
            let jws = parse_compact(&token, &Limits::default()).unwrap();
            assert_eq!(matches!(jws.algorithm, Algorithm::NotAllowed(_)), not_allowed, "{alg}");
            assert_eq!(matches!(jws.algorithm, Algorithm::Unsupported(_)), !not_allowed, "{alg}");
        }
    }

    #[test]
    fn rejects_malformed_headers() {
        let limits = Limits::default();
        let dup = format!("{}.{}.AA", b64(r#"{"alg":"ES256","alg":"none"}"#), b64("{}"));
        assert_eq!(parse_compact(&dup, &limits).unwrap_err().code, ReasonCode::JsonDuplicateKey);
        let crit = format!("{}.{}.AA", b64(r#"{"alg":"ES256","crit":["b64"],"b64":false}"#), b64("{}"));
        let e = parse_compact(&crit, &limits).unwrap_err();
        assert_eq!(e.code, ReasonCode::UnsupportedCriticalHeader);
        assert!(e.unsupported);
        let no_alg = format!("{}.{}.AA", b64(r#"{"typ":"JWT"}"#), b64("{}"));
        assert_eq!(parse_compact(&no_alg, &limits).unwrap_err().code, ReasonCode::MalformedJws);
        assert_eq!(parse_compact("a.b", &limits).unwrap_err().code, ReasonCode::MalformedJws);
        assert_eq!(parse_compact("a.b.c.d", &limits).unwrap_err().code, ReasonCode::MalformedJws);
        let padded = format!("{}=.{}.AA", b64(r#"{"alg":"ES256"}"#), b64("{}"));
        assert_eq!(parse_compact(&padded, &limits).unwrap_err().code, ReasonCode::MalformedJws);
    }

    #[test]
    fn numeric_dates() {
        let claims = json::parse_object(br#"{"a":1700000000,"b":1700000000.9,"c":"x","d":1e300}"#, 4).unwrap();
        assert_eq!(numeric_date(&claims, "a"), Ok(Some(1_700_000_000)));
        assert_eq!(numeric_date(&claims, "b"), Ok(Some(1_700_000_000)));
        assert_eq!(numeric_date(&claims, "c"), Err(()));
        assert_eq!(numeric_date(&claims, "d"), Err(()));
        assert_eq!(numeric_date(&claims, "zz"), Ok(None));
    }
}
