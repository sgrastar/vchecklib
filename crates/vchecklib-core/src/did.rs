//! Offline-resolvable DID methods: `did:key` and `did:jwk`. Both derive the
//! key from the identifier itself, so no network access is involved. Deriving
//! a key says nothing about who controls it; trust is a separate question.

use crate::b64;
use crate::crypto::{PublicKey, SignatureAlgorithm};
use crate::jose::jwk;
use crate::json;
use crate::report::ReasonCode;

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Longest multibase value accepted (a 64-byte signature encodes to 88 characters).
const MAX_BASE58_LEN: usize = 128;

/// Decode a base58btc string (Bitcoin alphabet).
pub(crate) fn base58_decode(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() > MAX_BASE58_LEN {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    for c in s.bytes() {
        let mut carry = BASE58_ALPHABET.iter().position(|a| *a == c)? as u32;
        for byte in out.iter_mut() {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            out.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let leading_zeros = s.bytes().take_while(|c| *c == b'1').count();
    out.extend(std::iter::repeat_n(0, leading_zeros));
    out.reverse();
    Some(out)
}

/// Decode a multibase value. Only base58btc (`z`) is accepted.
pub(crate) fn multibase_decode(s: &str) -> Option<Vec<u8>> {
    base58_decode(s.strip_prefix('z')?)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DidKeyError {
    /// Not a `did:key` / `did:jwk` identifier at all.
    NotApplicable,
    Malformed,
    /// A valid identifier whose key type this build cannot use.
    UnsupportedKeyType,
}

impl DidKeyError {
    pub fn code(&self) -> ReasonCode {
        match self {
            DidKeyError::UnsupportedKeyType => ReasonCode::KeyTypeUnsupported,
            _ => ReasonCode::KeyInvalid,
        }
    }
}

/// Strip a DID URL down to the DID (drops fragment, query and path).
pub(crate) fn did_of(url: &str) -> &str {
    let end = url.find(['#', '?', '/']).unwrap_or(url.len());
    &url[..end]
}

/// Which offline DID method an identifier uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DidMethod {
    Key,
    Jwk,
}

/// Derive the public key from a `did:key` or `did:jwk` DID (no fragment).
pub(crate) fn resolve_offline(
    did: &str,
    max_depth: usize,
) -> Result<(PublicKey, Option<SignatureAlgorithm>, DidMethod), DidKeyError> {
    if let Some(id) = did.strip_prefix("did:key:") {
        let bytes = multibase_decode(id).ok_or(DidKeyError::Malformed)?;
        // Multicodec prefixes, unsigned-varint encoded.
        return match bytes.as_slice() {
            [0xed, 0x01, key @ ..] if key.len() == 32 => Ok((PublicKey::Ed25519(key.to_vec()), None, DidMethod::Key)),
            [0xed, 0x01, ..] => Err(DidKeyError::Malformed),
            // p256-pub, p384-pub, secp256k1-pub, x25519-pub, bls12-381 g2: compressed points
            // or key types this build does not verify with.
            [0x80, 0x24, ..] | [0x81, 0x24, ..] | [0xe7, 0x01, ..] | [0xec, 0x01, ..] | [0xeb, 0x01, ..] => {
                Err(DidKeyError::UnsupportedKeyType)
            }
            _ => Err(DidKeyError::UnsupportedKeyType),
        };
    }
    if let Some(id) = did.strip_prefix("did:jwk:") {
        let bytes = b64::url_decode(id).map_err(|_| DidKeyError::Malformed)?;
        let value = json::parse(&bytes, max_depth).map_err(|_| DidKeyError::Malformed)?;
        return match jwk::parse_public_jwk(&value) {
            Ok(parsed) => Ok((parsed.key, parsed.alg, DidMethod::Jwk)),
            Err(jwk::JwkError::Unsupported) => Err(DidKeyError::UnsupportedKeyType),
            Err(jwk::JwkError::Malformed) => Err(DidKeyError::Malformed),
        };
    }
    Err(DidKeyError::NotApplicable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base58_vectors() {
        assert_eq!(base58_decode("StV1DL6CwTryKyV").unwrap(), b"hello world");
        assert_eq!(base58_decode("11").unwrap(), vec![0, 0]);
        assert_eq!(base58_decode("1112").unwrap(), vec![0, 0, 0, 1]);
        assert!(base58_decode("0OIl").is_none());
        assert!(base58_decode("").is_none());
    }

    #[test]
    fn did_key_ed25519() {
        // Key from W3C vc-di-eddsa Appendix B.3.
        let (key, _, method) = resolve_offline("did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2", 8).unwrap();
        assert_eq!(method, DidMethod::Key);
        match key {
            PublicKey::Ed25519(k) => assert_eq!(k.len(), 32),
            _ => panic!("expected Ed25519"),
        }
        assert_eq!(did_of("did:key:z6Mk#z6Mk"), "did:key:z6Mk");
        assert_eq!(resolve_offline("did:web:example.com", 8).unwrap_err(), DidKeyError::NotApplicable);
        assert_eq!(resolve_offline("did:key:zzzz", 8).unwrap_err(), DidKeyError::UnsupportedKeyType);
        assert_eq!(resolve_offline("did:key:abc", 8).unwrap_err(), DidKeyError::Malformed);
    }
}
