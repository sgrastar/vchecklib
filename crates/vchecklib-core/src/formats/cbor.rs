//! Strict CBOR (RFC 8949) data model on top of the `minicbor` tokenizer.
//!
//! Every node remembers the exact bytes it was decoded from, because mdoc
//! digests and COSE signatures are computed over the original encoding, never
//! over a re-encoding. Duplicate map keys, indefinite-length items, trailing
//! data and excessive nesting are rejected.

use crate::error::{Fail, PResult};
use crate::limits::Limits;
use crate::report::ReasonCode;
use minicbor::data::Type;
use minicbor::decode::Decoder;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Cbor<'a> {
    /// Unsigned and negative integers (major types 0 and 1).
    Int(i128),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Node<'a>>),
    Map(Vec<(Node<'a>, Node<'a>)>),
    Tag(u64, Box<Node<'a>>),
    Bool(bool),
    Null,
    Undefined,
    Float(f64),
    Simple(u8),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Node<'a> {
    pub value: Cbor<'a>,
    /// The encoded bytes of this item, including any tag and length headers.
    pub raw: &'a [u8],
}

impl<'a> Node<'a> {
    pub fn as_text(&self) -> Option<&'a str> {
        match self.value {
            Cbor::Text(t) => Some(t),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match self.value {
            Cbor::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i128> {
        match self.value {
            Cbor::Int(i) => Some(i),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Node<'a>]> {
        match &self.value {
            Cbor::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(Node<'a>, Node<'a>)]> {
        match &self.value {
            Cbor::Map(entries) => Some(entries),
            _ => None,
        }
    }

    /// Look up a text-keyed map entry.
    pub fn get(&self, key: &str) -> Option<&Node<'a>> {
        self.as_map()?.iter().find(|(k, _)| k.as_text() == Some(key)).map(|(_, v)| v)
    }

    /// Look up an integer-keyed map entry (COSE header labels).
    pub fn get_int(&self, key: i128) -> Option<&Node<'a>> {
        self.as_map()?.iter().find(|(k, _)| k.as_int() == Some(key)).map(|(_, v)| v)
    }

    /// The byte string wrapped by tag 24 (`#6.24(bstr .cbor T)`).
    pub fn embedded_cbor(&self) -> Option<&'a [u8]> {
        match &self.value {
            Cbor::Tag(24, inner) => inner.as_bytes(),
            _ => None,
        }
    }
}

/// Map keys compared by value, so that two encodings of the same key collide.
#[derive(PartialEq, Eq, Hash)]
enum KeyIdentity<'a> {
    Int(i128),
    Text(&'a str),
    Bytes(&'a [u8]),
    Other(&'a [u8]),
}

/// Most elements a container reserves room for before it has read them: a
/// declared length is a claim of the input, and nested containers could
/// otherwise reserve far more than the item limit lets them fill.
const INITIAL_CAPACITY: usize = 256;

fn malformed(detail: &str) -> Fail {
    Fail::malformed(ReasonCode::MalformedCbor, detail)
}

/// Widen an IEEE 754 binary16 value.
fn half_to_f64(bits: u16) -> f64 {
    let sign = if bits & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exponent = i32::from((bits >> 10) & 0x1f);
    let fraction = f64::from(bits & 0x3ff);
    let magnitude = match exponent {
        0 => fraction * 2f64.powi(-24),
        31 if fraction == 0.0 => f64::INFINITY,
        31 => f64::NAN,
        e => (1.0 + fraction / 1024.0) * 2f64.powi(e - 15),
    };
    sign * magnitude
}

struct Reader<'a, 'l> {
    decoder: Decoder<'a>,
    input: &'a [u8],
    limits: &'l Limits,
    items: usize,
}

impl<'a> Reader<'a, '_> {
    fn node(&mut self, depth: usize) -> PResult<Node<'a>> {
        self.items += 1;
        if self.items > self.limits.max_cbor_items {
            return Err(Fail::malformed(ReasonCode::LimitExceeded, "too many CBOR items"));
        }
        let start = self.decoder.position();
        let err = |_| malformed("invalid or truncated CBOR");
        let kind = self.decoder.datatype().map_err(err)?;
        let value = match kind {
            Type::U8 | Type::U16 | Type::U32 | Type::U64 | Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => {
                Cbor::Int(i128::from(self.decoder.int().map_err(err)?))
            }
            Type::Bytes => Cbor::Bytes(self.decoder.bytes().map_err(err)?),
            Type::String => Cbor::Text(self.decoder.str().map_err(err)?),
            Type::Bool => Cbor::Bool(self.decoder.bool().map_err(err)?),
            Type::Null => {
                self.decoder.null().map_err(err)?;
                Cbor::Null
            }
            Type::Undefined => {
                self.decoder.undefined().map_err(err)?;
                Cbor::Undefined
            }
            Type::F16 => {
                // 0xf9 followed by an IEEE 754 binary16 value.
                let bytes = self.input.get(start + 1..start + 3).ok_or_else(|| malformed("truncated CBOR"))?;
                self.decoder.set_position(start + 3);
                Cbor::Float(half_to_f64(u16::from_be_bytes([bytes[0], bytes[1]])))
            }
            Type::F32 => Cbor::Float(f64::from(self.decoder.f32().map_err(err)?)),
            Type::F64 => Cbor::Float(self.decoder.f64().map_err(err)?),
            Type::Simple => Cbor::Simple(self.decoder.simple().map_err(err)?),
            Type::Tag => {
                if depth == 0 {
                    return Err(Fail::malformed(
                        ReasonCode::NestingTooDeep,
                        "CBOR nesting exceeds the configured limit",
                    ));
                }
                let tag = self.decoder.tag().map_err(err)?.as_u64();
                Cbor::Tag(tag, Box::new(self.node(depth - 1)?))
            }
            Type::Array => {
                if depth == 0 {
                    return Err(Fail::malformed(
                        ReasonCode::NestingTooDeep,
                        "CBOR nesting exceeds the configured limit",
                    ));
                }
                let len = self.decoder.array().map_err(err)?.ok_or_else(|| malformed("indefinite length"))?;
                // Each element needs at least one byte; this bounds allocation by input size.
                if len > (self.input.len() - self.decoder.position()) as u64 {
                    return Err(malformed("array length exceeds the remaining input"));
                }
                let mut items = Vec::with_capacity((len as usize).min(INITIAL_CAPACITY));
                for _ in 0..len {
                    items.push(self.node(depth - 1)?);
                }
                Cbor::Array(items)
            }
            Type::Map => {
                if depth == 0 {
                    return Err(Fail::malformed(
                        ReasonCode::NestingTooDeep,
                        "CBOR nesting exceeds the configured limit",
                    ));
                }
                let len = self.decoder.map().map_err(err)?.ok_or_else(|| malformed("indefinite length"))?;
                if len.saturating_mul(2) > (self.input.len() - self.decoder.position()) as u64 {
                    return Err(malformed("map length exceeds the remaining input"));
                }
                let mut entries = Vec::with_capacity((len as usize).min(INITIAL_CAPACITY));
                let mut seen = HashSet::with_capacity((len as usize).min(INITIAL_CAPACITY));
                for _ in 0..len {
                    let key = self.node(depth - 1)?;
                    let identity = match key.value {
                        Cbor::Int(i) => KeyIdentity::Int(i),
                        Cbor::Text(t) => KeyIdentity::Text(t),
                        Cbor::Bytes(b) => KeyIdentity::Bytes(b),
                        _ => KeyIdentity::Other(key.raw),
                    };
                    if !seen.insert(identity) {
                        return Err(Fail::malformed(ReasonCode::CborDuplicateKey, "CBOR map contains a duplicate key"));
                    }
                    let value = self.node(depth - 1)?;
                    entries.push((key, value));
                }
                Cbor::Map(entries)
            }
            Type::BytesIndef | Type::StringIndef | Type::ArrayIndef | Type::MapIndef | Type::Break => {
                return Err(malformed("indefinite-length CBOR items are not accepted"));
            }
            Type::Unknown(_) => return Err(malformed("reserved or malformed CBOR item")),
        };
        Ok(Node { value, raw: &self.input[start..self.decoder.position()] })
    }
}

/// Decode exactly one CBOR data item spanning the whole input.
pub(crate) fn decode<'a>(input: &'a [u8], limits: &Limits) -> PResult<Node<'a>> {
    let mut reader = Reader { decoder: Decoder::new(input), input, limits, items: 0 };
    let node = reader.node(limits.max_depth)?;
    if reader.decoder.position() != input.len() {
        return Err(malformed("trailing data after the CBOR item"));
    }
    Ok(node)
}

/// Append a CBOR head (major type and argument) in preferred serialization.
pub(crate) fn write_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let m = major << 5;
    match value {
        0..=23 => out.push(m | value as u8),
        24..=0xff => out.extend([m | 24, value as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((value as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend((value as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend(value.to_be_bytes());
        }
    }
}

pub(crate) fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_head(out, 2, bytes.len() as u64);
    out.extend(bytes);
}

pub(crate) fn write_text(out: &mut Vec<u8>, text: &str) {
    write_head(out, 3, text.len() as u64);
    out.extend(text.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn decodes_and_keeps_raw_bytes() {
        // {"a": 1, "b": [h'0102', 24(h'A0')], -1: true}
        let bytes = hex("a3616101616282420102d81841a020f5");
        let node = decode(&bytes, &Limits::default()).unwrap();
        assert_eq!(node.get("a").unwrap().as_int(), Some(1));
        let items = node.get("b").unwrap().as_array().unwrap();
        assert_eq!(items[0].as_bytes(), Some(&[1u8, 2][..]));
        assert_eq!(items[1].embedded_cbor(), Some(&[0xa0u8][..]));
        assert_eq!(items[1].raw, &hex("d81841a0")[..]);
        assert_eq!(node.get_int(-1).unwrap().value, Cbor::Bool(true));
        assert_eq!(node.raw, &bytes[..]);
    }

    #[test]
    fn rejects_duplicates_indefinite_trailing_and_depth() {
        let limits = Limits::default();
        // {"a":1,"a":2}
        assert_eq!(decode(&hex("a2616101616102"), &limits).unwrap_err().code, ReasonCode::CborDuplicateKey);
        // {1:0, 0x1801 (non-preferred 1):0} collides by value
        assert_eq!(decode(&hex("a20100180100"), &limits).unwrap_err().code, ReasonCode::CborDuplicateKey);
        // indefinite array
        assert_eq!(decode(&hex("9f01ff"), &limits).unwrap_err().code, ReasonCode::MalformedCbor);
        // trailing byte
        assert_eq!(decode(&hex("0100"), &limits).unwrap_err().code, ReasonCode::MalformedCbor);
        // truncated
        assert_eq!(decode(&hex("a16161"), &limits).unwrap_err().code, ReasonCode::MalformedCbor);
        // declared length far beyond the input
        assert_eq!(decode(&hex("9b00000000ffffffff"), &limits).unwrap_err().code, ReasonCode::MalformedCbor);
        let tight = Limits { max_depth: 2, ..Limits::default() };
        assert_eq!(decode(&hex("81818101"), &tight).unwrap_err().code, ReasonCode::NestingTooDeep);
        assert!(decode(&hex("818101"), &tight).is_ok());
    }

    #[test]
    fn half_precision_floats() {
        let limits = Limits::default();
        for (bytes, expected) in [("f93c00", 1.0), ("f93e00", 1.5), ("f9c400", -4.0), ("f90001", 5.960464477539063e-8)]
        {
            assert_eq!(decode(&hex(bytes), &limits).unwrap().value, Cbor::Float(expected), "{bytes}");
        }
        assert_eq!(decode(&hex("f97c00"), &limits).unwrap().value, Cbor::Float(f64::INFINITY));
    }

    #[test]
    fn encodes_heads() {
        let mut out = Vec::new();
        write_text(&mut out, "Signature1");
        write_bytes(&mut out, &[0u8; 24]);
        assert_eq!(&out[..11], &hex("6a5369676e617475726531")[..]);
        assert_eq!(&out[11..13], &[0x58, 24]);
    }
}
