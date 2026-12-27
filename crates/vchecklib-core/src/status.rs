//! Credential status: the reference a credential carries, and its evaluation
//! against a status list the host fetched.
//!
//! Two mechanisms are implemented: IETF Token Status List
//! (draft-ietf-oauth-status-list-22, JWT and CWT form) and W3C Bitstring
//! Status List v1.0. The core never fetches anything: it names the URL it needs and
//! evaluates the bytes it is given.

use serde_json::Value;

/// Smallest list the W3C specification allows (section 3.2, step 2).
pub(crate) const BITSTRING_MINIMUM_ENTRIES: u64 = 131_072;

/// Most status entries evaluated for one credential.
pub(crate) const MAX_STATUS_ENTRIES: usize = 8;

/// One `BitstringStatusListEntry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BitstringEntry {
    pub purpose: String,
    pub index: u64,
    pub list: String,
}

/// The status reference found in a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StatusRef {
    /// `status.status_list` of a JWT, an SD-JWT or the MSO of an mdoc.
    TokenStatusList { uri: String, index: u64 },
    /// `credentialStatus` entries of type `BitstringStatusListEntry` that
    /// state revocation or suspension.
    Bitstring(Vec<BitstringEntry>),
    /// A reference of a kind that is not evaluated.
    Unsupported(&'static str),
    /// A reference of a supported kind that breaks the rules of its
    /// specification.
    Malformed(&'static str),
}

impl StatusRef {
    /// From the `status` claim of a JWT (Token Status List section 6.2).
    pub fn from_token_claim(status: &Value) -> Self {
        let Some(list) = status.get("status_list") else {
            return StatusRef::Unsupported("the status claim uses a mechanism other than status_list");
        };
        match (list.get("idx").and_then(Value::as_u64), list.get("uri").and_then(Value::as_str)) {
            (Some(index), Some(uri)) => StatusRef::TokenStatusList { uri: uri.to_string(), index },
            _ => StatusRef::Malformed("status_list needs a non-negative integer idx and a string uri"),
        }
    }

    /// From `credentialStatus` of a W3C credential: one entry or an array.
    pub fn from_credential_status(status: &Value) -> Self {
        let entries: Vec<&Value> = match status {
            Value::Array(many) => many.iter().collect(),
            one => vec![one],
        };
        let mut out = Vec::new();
        let mut other = false;
        if entries.len() > 4 * MAX_STATUS_ENTRIES {
            return StatusRef::Unsupported("credentialStatus has more entries than are evaluated");
        }
        for entry in entries {
            if entry.get("type").and_then(Value::as_str) != Some("BitstringStatusListEntry") {
                other = true;
                continue;
            }
            if entry.get("statusSize").is_some_and(|size| size.as_u64() != Some(1)) {
                return StatusRef::Unsupported("status entries wider than one bit are not evaluated");
            }
            let purpose = entry.get("statusPurpose").and_then(Value::as_str);
            // The index is a base-10 string (section 2.1).
            let index = entry.get("statusListIndex").and_then(Value::as_str).and_then(decimal);
            let list = entry.get("statusListCredential").and_then(Value::as_str);
            let (Some(purpose), Some(index), Some(list)) = (purpose, index, list) else {
                return StatusRef::Malformed(
                    "a BitstringStatusListEntry needs statusPurpose, a decimal string statusListIndex and statusListCredential",
                );
            };
            match purpose {
                "revocation" | "suspension" => {
                    out.push(BitstringEntry { purpose: purpose.to_string(), index, list: list.to_string() })
                }
                // "refresh" and "message" do not affect validity.
                _ => other = true,
            }
        }
        if out.len() > MAX_STATUS_ENTRIES {
            StatusRef::Unsupported("credentialStatus has more entries than are evaluated")
        } else if !out.is_empty() {
            StatusRef::Bitstring(out)
        } else if other {
            StatusRef::Unsupported("credentialStatus states neither revocation nor suspension in a supported form")
        } else {
            StatusRef::Malformed("credentialStatus is empty")
        }
    }

    /// URLs of the status lists this reference needs: none in a build that
    /// evaluates no list, so that nothing is fetched for nothing.
    pub fn urls(&self) -> Vec<&str> {
        if !cfg!(feature = "status") {
            return Vec::new();
        }
        match self {
            StatusRef::TokenStatusList { uri, .. } => vec![uri.as_str()],
            StatusRef::Bitstring(entries) => {
                let mut urls: Vec<&str> = entries.iter().map(|e| e.list.as_str()).collect();
                urls.dedup();
                urls
            }
            StatusRef::Unsupported(_) | StatusRef::Malformed(_) => Vec::new(),
        }
    }
}

/// A canonical base-10 non-negative integer.
fn decimal(text: &str) -> Option<u64> {
    let canonical =
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

/// Why a compressed list could not be expanded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InflateError {
    Malformed,
    TooLarge,
}

/// Expand ZLIB data (RFC 1950) to at most `limit` bytes.
#[cfg(feature = "status")]
pub(crate) fn inflate_zlib(data: &[u8], limit: usize) -> Result<Vec<u8>, InflateError> {
    use miniz_oxide::inflate::{decompress_to_vec_zlib_with_limit, TINFLStatus};
    decompress_to_vec_zlib_with_limit(data, limit).map_err(|e| match e.status {
        TINFLStatus::HasMoreOutput => InflateError::TooLarge,
        _ => InflateError::Malformed,
    })
}

/// Expand a single-member GZIP file (RFC 1952) to at most `limit` bytes,
/// checking its length and CRC-32 trailer.
#[cfg(feature = "status")]
pub(crate) fn inflate_gzip(data: &[u8], limit: usize) -> Result<Vec<u8>, InflateError> {
    use miniz_oxide::inflate::{decompress_to_vec_with_limit, TINFLStatus};
    const FHCRC: u8 = 2;
    const FEXTRA: u8 = 4;
    const FNAME: u8 = 8;
    const FCOMMENT: u8 = 16;
    let malformed = InflateError::Malformed;
    if data.len() < 18 || data[..3] != [0x1f, 0x8b, 8] || data[3] & 0xe0 != 0 {
        return Err(malformed);
    }
    let flags = data[3];
    let mut at = 10;
    if flags & FEXTRA != 0 {
        let length =
            usize::from(u16::from_le_bytes([*data.get(at).ok_or(malformed)?, *data.get(at + 1).ok_or(malformed)?]));
        at += 2 + length;
    }
    for flag in [FNAME, FCOMMENT] {
        if flags & flag != 0 {
            let end = data.get(at..).and_then(|rest| rest.iter().position(|b| *b == 0)).ok_or(malformed)?;
            at += end + 1;
        }
    }
    if flags & FHCRC != 0 {
        at += 2;
    }
    let body_end = data.len() - 8;
    let body = data.get(at..body_end).ok_or(malformed)?;
    let out = decompress_to_vec_with_limit(body, limit).map_err(|e| match e.status {
        TINFLStatus::HasMoreOutput => InflateError::TooLarge,
        _ => malformed,
    })?;
    let trailer = &data[body_end..];
    let crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    if crc != crc32(&out) || size != out.len() as u32 {
        return Err(malformed);
    }
    Ok(out)
}

/// CRC-32 (IEEE 802.3), bit by bit: status lists are small.
pub(crate) fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Status of entry `index` in a Token Status List byte array with `bits`
/// bits per entry: entries are packed from the least significant bit of each
/// byte (section 4.1). `None` when the index is outside the list.
pub(crate) fn token_status(list: &[u8], bits: u8, index: u64) -> Option<u8> {
    let position = index.checked_mul(u64::from(bits))?;
    let byte = *list.get(usize::try_from(position / 8).ok()?)?;
    let mask = if bits == 8 { 0xff } else { (1u8 << bits) - 1 };
    Some((byte >> (position % 8)) & mask)
}

/// Bit `index` of a Bitstring Status List: index 0 is the left-most bit
/// (section 2.2). `None` when the index is outside the list.
pub(crate) fn bitstring_bit(list: &[u8], index: u64) -> Option<bool> {
    let byte = *list.get(usize::try_from(index / 8).ok()?)?;
    Some(byte & (0x80 >> (index % 8)) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn token_status_list_examples_from_the_specification() {
        // draft-ietf-oauth-status-list section 4.1, one bit per entry.
        let expected = [1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1];
        for (index, status) in expected.iter().enumerate() {
            assert_eq!(token_status(&[0xb9, 0xa3], 1, index as u64), Some(*status), "index {index}");
        }
        assert_eq!(token_status(&[0xb9, 0xa3], 1, 16), None);
        // Two bits per entry.
        let expected = [1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3];
        for (index, status) in expected.iter().enumerate() {
            assert_eq!(token_status(&[0xc9, 0x44, 0xf9], 2, index as u64), Some(*status), "index {index}");
        }
        assert_eq!(token_status(&[0xc9, 0x44, 0xf9], 2, 12), None);
        assert_eq!(token_status(&[0x12, 0xab], 8, 1), Some(0xab));
        assert_eq!(token_status(&[0x12, 0xab], 4, 3), Some(0x0a));
        assert_eq!(token_status(&[0xff], 1, u64::MAX), None);
    }

    #[cfg(feature = "status")]
    #[test]
    fn decompression() {
        // The compressed forms of the two examples above.
        let hex = |s: &str| {
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect::<Vec<_>>()
        };
        assert_eq!(inflate_zlib(&hex("78dadbb918000217015d"), 64), Ok(vec![0xb9, 0xa3]));
        assert_eq!(inflate_zlib(&hex("78da3be9f2130003df0207"), 64), Ok(vec![0xc9, 0x44, 0xf9]));
        assert_eq!(inflate_zlib(&hex("78dadbb918000217015d"), 1), Err(InflateError::TooLarge));
        assert_eq!(inflate_zlib(&hex("78dadbb918000217015e"), 64), Err(InflateError::Malformed), "checksum");
        assert_eq!(inflate_zlib(b"", 64), Err(InflateError::Malformed));

        // `printf 'hello' | gzip -n`
        let gzip = hex("1f8b0800000000000003cb48cdc9c9070086a6103605000000");
        assert_eq!(inflate_gzip(&gzip, 64), Ok(b"hello".to_vec()));
        assert_eq!(inflate_gzip(&gzip, 4), Err(InflateError::TooLarge));
        let mut bad_crc = gzip.clone();
        bad_crc[17] ^= 1;
        assert_eq!(inflate_gzip(&bad_crc, 64), Err(InflateError::Malformed));
        assert_eq!(inflate_gzip(&gzip[..12], 64), Err(InflateError::Malformed));
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn bitstring_order() {
        assert_eq!(bitstring_bit(&[0x80, 0x01], 0), Some(true));
        assert_eq!(bitstring_bit(&[0x80, 0x01], 1), Some(false));
        assert_eq!(bitstring_bit(&[0x80, 0x01], 15), Some(true));
        assert_eq!(bitstring_bit(&[0x80, 0x01], 16), None);
    }

    #[test]
    fn references() {
        let token = json!({"status_list": {"idx": 7, "uri": "https://issuer.example/status/1"}});
        assert_eq!(
            StatusRef::from_token_claim(&token),
            StatusRef::TokenStatusList { uri: "https://issuer.example/status/1".into(), index: 7 }
        );
        assert!(matches!(
            StatusRef::from_token_claim(&json!({"status_list": {"idx": -1, "uri": "x"}})),
            StatusRef::Malformed(_)
        ));
        assert!(matches!(StatusRef::from_token_claim(&json!({"other": 1})), StatusRef::Unsupported(_)));

        let entry = |purpose: &str, index: Value| json!({"type": "BitstringStatusListEntry", "statusPurpose": purpose, "statusListIndex": index, "statusListCredential": "https://issuer.example/list"});
        let both =
            json!([entry("revocation", json!("94567")), entry("suspension", json!("3")), entry("message", json!("1"))]);
        let StatusRef::Bitstring(entries) = StatusRef::from_credential_status(&both) else { panic!() };
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].index, 94567);
        // Nothing is asked for in a build that evaluates no list.
        let wanted = if cfg!(feature = "status") { vec!["https://issuer.example/list"] } else { Vec::new() };
        assert_eq!(StatusRef::from_credential_status(&both).urls(), wanted);
        // The index is a string, in canonical decimal.
        for bad in [json!(5), json!("05"), json!("-1"), json!("")] {
            assert!(matches!(StatusRef::from_credential_status(&entry("revocation", bad)), StatusRef::Malformed(_)));
        }
        assert!(matches!(
            StatusRef::from_credential_status(&json!({"type": "StatusList2021Entry"})),
            StatusRef::Unsupported(_)
        ));
        assert!(matches!(StatusRef::from_credential_status(&entry("message", json!("1"))), StatusRef::Unsupported(_)));
    }
}
