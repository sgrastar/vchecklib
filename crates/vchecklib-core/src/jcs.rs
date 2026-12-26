//! JSON Canonicalization Scheme (RFC 8785), implemented here because Data
//! Integrity JCS cryptosuites sign the canonical bytes.

use serde_json::Value;

/// Canonical serialization of `value`. Returns `None` if a number cannot be
/// represented exactly as a finite IEEE 754 double, as I-JSON requires.
pub(crate) fn canonicalize(value: &Value) -> Option<String> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Some(out)
}

fn write_value(value: &Value, out: &mut String) -> Option<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            // JCS serializes every number as an IEEE 754 double. An integer that
            // a double cannot hold exactly would be signed as a different value
            // than the one reported, so it is refused rather than rounded.
            let exact = match (n.as_i64(), n.as_u64()) {
                (Some(i), _) => (i as f64) as i128 == i128::from(i),
                (None, Some(u)) => (u as f64) as i128 == i128::from(u),
                (None, None) => true,
            };
            if !exact {
                return None;
            }
            out.push_str(&es_number(n.as_f64()?)?)
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 section 3.2.3: sort by UTF-16 code units.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(&map[key.as_str()], out)?;
            }
            out.push('}');
        }
    }
    Some(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// ECMAScript `Number::toString` (ECMA-262 section 6.1.6.1.20), as required by
/// RFC 8785 section 3.2.2.3.
fn es_number(v: f64) -> Option<String> {
    if !v.is_finite() {
        return None;
    }
    if v == 0.0 {
        return Some("0".to_string());
    }
    // Rust's `{:e}` yields the shortest digit string that round-trips,
    // which is the digit string ECMAScript specifies.
    let sci = format!("{:e}", v.abs());
    let (mantissa, exp) = sci.split_once('e')?;
    let exp: i32 = exp.parse().ok()?;
    let mut digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    if let Some(even) = tie_broken_to_even(v.abs(), &digits, exp) {
        digits = even;
    }
    let k = digits.len() as i32;
    let n = exp + 1;
    let mut s = String::new();
    if v < 0.0 {
        s.push('-');
    }
    if k <= n && n <= 21 {
        s.push_str(&digits);
        s.extend(std::iter::repeat_n('0', (n - k) as usize));
    } else if 0 < n && n <= 21 {
        s.push_str(&digits[..n as usize]);
        s.push('.');
        s.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        s.push_str("0.");
        s.extend(std::iter::repeat_n('0', (-n) as usize));
        s.push_str(&digits);
    } else {
        let e = n - 1;
        s.push_str(&digits[..1]);
        if k > 1 {
            s.push('.');
            s.push_str(&digits[1..]);
        }
        s.push('e');
        s.push(if e < 0 { '-' } else { '+' });
        s.push_str(&e.abs().to_string());
    }
    Some(s)
}

/// ECMAScript picks, among the shortest digit strings that round-trip, the one
/// closest to the exact value, and on an exact tie the even one ("Note 2" of
/// Number::toString; RFC 8785 Appendix B, note 4). Rust resolves that tie
/// upwards, so the tie case is detected from the exact decimal expansion.
fn tie_broken_to_even(v: f64, digits: &str, exp: i32) -> Option<String> {
    // 767 significant digits are enough to print any finite double exactly.
    let exact = format!("{:.766e}", v);
    let exact: String = exact.split_once('e')?.0.chars().filter(|c| *c != '.').collect();
    let exact = exact.trim_end_matches('0');
    let k = digits.len();
    if exact.len() != k + 1 || !exact.ends_with('5') {
        return None;
    }
    let truncated = &exact[..k];
    let last = truncated.as_bytes()[k - 1] - b'0';
    if truncated == digits || last % 2 != 0 {
        // Already the lower neighbour, or the lower neighbour is odd.
        return None;
    }
    // The even lower neighbour must itself round-trip to be a valid choice.
    let candidate = format!("{}.{}e{}", &truncated[..1], &truncated[1..], exp);
    (candidate.parse::<f64>().ok()? == v).then(|| truncated.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_a_double_cannot_hold_are_refused() {
        let parse = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        assert_eq!(canonicalize(&parse("[9007199254740992]")).as_deref(), Some("[9007199254740992]"));
        assert_eq!(canonicalize(&parse("[9007199254740993]")), None);
        assert_eq!(canonicalize(&parse("[-9007199254740993]")), None);
        assert_eq!(canonicalize(&parse("[18446744073709551615]")), None);
        assert_eq!(canonicalize(&parse("[1e21, 0.1]")).as_deref(), Some("[1e+21,0.1]"));
    }

    /// RFC 8785 Appendix B: IEEE 754 bit patterns and their serialization.
    #[test]
    fn rfc8785_number_vectors() {
        let cases: &[(u64, &str)] = &[
            (0x0000000000000000, "0"),
            (0x8000000000000000, "0"),
            (0x0000000000000001, "5e-324"),
            (0x8000000000000001, "-5e-324"),
            (0x7fefffffffffffff, "1.7976931348623157e+308"),
            (0xffefffffffffffff, "-1.7976931348623157e+308"),
            (0x4340000000000000, "9007199254740992"),
            (0xc340000000000000, "-9007199254740992"),
            (0x4430000000000000, "295147905179352830000"),
            (0x44b52d02c7e14af5, "9.999999999999997e+22"),
            (0x44b52d02c7e14af6, "1e+23"),
            (0x44b52d02c7e14af7, "1.0000000000000001e+23"),
            (0x444b1ae4d6e2ef4e, "999999999999999700000"),
            (0x444b1ae4d6e2ef4f, "999999999999999900000"),
            (0x444b1ae4d6e2ef50, "1e+21"),
            (0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"),
            (0x3eb0c6f7a0b5ed8d, "0.000001"),
            (0x41b3de4355555553, "333333333.3333332"),
            (0x41b3de4355555554, "333333333.33333325"),
            (0x41b3de4355555555, "333333333.3333333"),
            (0x41b3de4355555556, "333333333.3333334"),
            (0x41b3de4355555557, "333333333.33333343"),
            (0xbecbf647612f3696, "-0.0000033333333333333333"),
            (0x43143ff3c1cb0959, "1424953923781206.2"),
        ];
        for (bits, expected) in cases {
            assert_eq!(es_number(f64::from_bits(*bits)).unwrap(), *expected, "{bits:016x}");
        }
        assert!(es_number(f64::NAN).is_none());
        assert!(es_number(f64::INFINITY).is_none());
    }

    /// RFC 8785 section 3.2.2 / 3.2.3 examples.
    #[test]
    fn rfc8785_structure_vectors() {
        let input = r#"{
            "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
            "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
            "literals": [null, true, false]
        }"#;
        let v: Value = serde_json::from_str(input).unwrap();
        assert_eq!(
            canonicalize(&v).unwrap(),
            "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\"string\":\"\u{20ac}$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}"
        );

        let sorting = r#"{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}"#;
        let v: Value = serde_json::from_str(sorting).unwrap();
        let canon = canonicalize(&v).unwrap();
        let order: Vec<usize> = [
            "Carriage Return",
            "One",
            "Control",
            "Latin Small Letter O With Diaeresis",
            "Euro Sign",
            "Emoji: Grinning Face",
            "Hebrew Letter Dalet With Dagesh",
        ]
        .iter()
        .map(|s| canon.find(s).unwrap())
        .collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{canon}");
    }
}
