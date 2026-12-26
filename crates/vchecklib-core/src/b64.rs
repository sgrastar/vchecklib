//! Strict Base64 decoding. JOSE and SD-JWT use unpadded base64url; padding,
//! the standard alphabet and non-canonical trailing bits are rejected.

use crate::error::{Fail, PResult};
use crate::report::ReasonCode;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

pub(crate) fn url_decode(s: &str) -> PResult<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|_| Fail::malformed(ReasonCode::MalformedBase64, "invalid unpadded base64url"))
}

pub(crate) fn url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Standard padded Base64, used only for `x5c` certificate values (RFC 7515 section 4.1.6).
#[cfg_attr(not(feature = "x509"), allow(dead_code))]
pub(crate) fn std_decode(s: &str) -> PResult<Vec<u8>> {
    STANDARD.decode(s.as_bytes()).map_err(|_| Fail::malformed(ReasonCode::MalformedBase64, "invalid base64"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strictness() {
        assert_eq!(url_decode("aGVsbG8").unwrap(), b"hello");
        assert!(url_decode("aGVsbG8=").is_err(), "padding");
        assert!(url_decode("aGVs bG8").is_err(), "whitespace");
        assert!(url_decode("+/+/").is_err(), "standard alphabet");
        assert!(url_decode("aGVsbG9").is_err(), "non-canonical trailing bits");
        assert_eq!(url_encode(&[0xfb, 0xff]), "-_8");
    }
}
