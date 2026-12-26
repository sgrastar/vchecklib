//! Strict JSON parsing: duplicate object keys and excessive nesting are
//! rejected instead of being silently resolved (SEC-02).

use crate::error::{Fail, PResult};
use crate::report::ReasonCode;
use serde::de::{DeserializeSeed, Deserializer, Error as DeError, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt;

const DUPLICATE_MARKER: &str = "vchecklib-duplicate-key";
const DEPTH_MARKER: &str = "vchecklib-nesting-too-deep";

struct Strict {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: DeError>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v).map(Value::Number).ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        if self.depth == 0 {
            return Err(A::Error::custom(DEPTH_MARKER));
        }
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(Strict { depth: self.depth - 1 })? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        if self.depth == 0 {
            return Err(A::Error::custom(DEPTH_MARKER));
        }
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(A::Error::custom(DUPLICATE_MARKER));
            }
            let value = map.next_value_seed(Strict { depth: self.depth - 1 })?;
            out.insert(key, value);
        }
        Ok(Value::Object(out))
    }
}

/// Parse a complete JSON document. Trailing data, duplicate keys, invalid
/// UTF-8 and nesting deeper than `max_depth` are errors.
pub(crate) fn parse(bytes: &[u8], max_depth: usize) -> PResult<Value> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let classify = |e: serde_json::Error| {
        let msg = e.to_string();
        if msg.contains(DUPLICATE_MARKER) {
            Fail::malformed(ReasonCode::JsonDuplicateKey, "JSON object contains a duplicate key")
        } else if msg.contains(DEPTH_MARKER) || msg.contains("recursion limit") {
            Fail::malformed(ReasonCode::NestingTooDeep, "JSON nesting exceeds the configured limit")
        } else {
            Fail::malformed(ReasonCode::MalformedJson, "input is not valid JSON")
        }
    };
    let value = Strict { depth: max_depth }.deserialize(&mut de).map_err(classify)?;
    de.end().map_err(classify)?;
    Ok(value)
}

/// Parse a JSON document that must be an object.
pub(crate) fn parse_object(bytes: &[u8], max_depth: usize) -> PResult<Map<String, Value>> {
    match parse(bytes, max_depth)? {
        Value::Object(m) => Ok(m),
        _ => Err(Fail::malformed(ReasonCode::MalformedJson, "expected a JSON object")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_plain_documents() {
        let v = parse(br#"{"a":[1,2,{"b":null}],"c":"x","d":1.5,"e":-3}"#, 8).unwrap();
        assert_eq!(v["a"][2]["b"], Value::Null);
        assert_eq!(v["d"], serde_json::json!(1.5));
    }

    #[test]
    fn rejects_duplicate_keys() {
        let e = parse(br#"{"alg":"ES256","alg":"none"}"#, 8).unwrap_err();
        assert_eq!(e.code, ReasonCode::JsonDuplicateKey);
        let e = parse(br#"{"a":{"b":1,"b":2}}"#, 8).unwrap_err();
        assert_eq!(e.code, ReasonCode::JsonDuplicateKey);
    }

    #[test]
    fn rejects_deep_nesting_and_trailing_data() {
        let e = parse(b"[[[[1]]]]", 3).unwrap_err();
        assert_eq!(e.code, ReasonCode::NestingTooDeep);
        assert!(parse(b"[[[1]]]", 3).is_ok());
        assert_eq!(parse(b"{} {}", 8).unwrap_err().code, ReasonCode::MalformedJson);
        assert_eq!(parse(b"\xff", 8).unwrap_err().code, ReasonCode::MalformedJson);
        assert_eq!(parse(b"", 8).unwrap_err().code, ReasonCode::MalformedJson);
    }
}
