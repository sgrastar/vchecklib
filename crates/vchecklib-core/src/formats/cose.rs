//! COSE_Sign1 (RFC 9052) as used by mdoc `issuerAuth`.

use super::cbor::{self, Cbor, Node};
use crate::crypto::{PublicKey, SignatureAlgorithm};
use crate::error::{Fail, PResult};
use crate::limits::Limits;
use crate::report::ReasonCode;

const LABEL_ALG: i128 = 1;
const LABEL_CRIT: i128 = 2;
const LABEL_KID: i128 = 4;
const LABEL_TYP: i128 = 16;
const LABEL_X5CHAIN: i128 = 33;
/// Most parameters read from one header bucket.
const MAX_HEADER_PARAMETERS: usize = 64;

/// Classification of the COSE `alg` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoseAlgorithm {
    Supported(SignatureAlgorithm),
    /// A registered or unknown algorithm this build does not implement.
    Unsupported(i128),
}

impl CoseAlgorithm {
    pub fn name(self) -> String {
        match self {
            CoseAlgorithm::Supported(alg) => alg.jose_name().to_string(),
            CoseAlgorithm::Unsupported(id) => format!("COSE {id}"),
        }
    }
}

fn classify(alg: i128) -> CoseAlgorithm {
    match alg {
        // ES256 and its fully specified form ESP256 (RFC 9864).
        -7 | -9 => CoseAlgorithm::Supported(SignatureAlgorithm::Es256),
        -35 | -51 => CoseAlgorithm::Supported(SignatureAlgorithm::Es384),
        // EdDSA and the fully specified Ed25519; an Ed448 key is rejected by the key-type check.
        -8 | -19 => CoseAlgorithm::Supported(SignatureAlgorithm::Ed25519),
        -257 => CoseAlgorithm::Supported(SignatureAlgorithm::Rs256),
        -37 => CoseAlgorithm::Supported(SignatureAlgorithm::Ps256),
        other => CoseAlgorithm::Unsupported(other),
    }
}

pub(crate) struct Sign1<'a> {
    /// Content of the protected-header byte string, exactly as received.
    pub protected: &'a [u8],
    pub algorithm: CoseAlgorithm,
    /// DER certificates from `x5chain`, leaf first.
    pub x5chain: Vec<&'a [u8]>,
    /// Whether `x5chain` is in the protected header, and so covered by the signature.
    pub x5chain_protected: bool,
    /// `typ` (RFC 9596) of the protected header, when it is a text string.
    pub typ: Option<&'a str>,
    /// `typ` of the protected header, when it is a CoAP Content-Format number.
    pub typ_content_format: Option<i128>,
    /// `kid`, from either bucket.
    pub kid: Option<&'a [u8]>,
    /// A `kid` is present and is not a byte string.
    pub kid_is_not_bytes: bool,
    pub payload: Option<&'a [u8]>,
    pub signature: &'a [u8],
}

fn malformed(detail: &str) -> Fail {
    Fail::malformed(ReasonCode::MalformedCose, detail)
}

fn x5chain<'a>(node: &Node<'a>, limits: &Limits) -> PResult<Vec<&'a [u8]>> {
    let chain: Vec<&[u8]> = match &node.value {
        Cbor::Bytes(single) => vec![*single],
        Cbor::Array(items) if !items.is_empty() => items
            .iter()
            .map(|item| item.as_bytes().ok_or_else(|| malformed("x5chain contains a non-bstr")))
            .collect::<PResult<_>>()?,
        _ => return Err(malformed("x5chain is neither a bstr nor a non-empty array of bstr")),
    };
    if chain.len() > limits.max_certificates {
        return Err(Fail::malformed(ReasonCode::LimitExceeded, "x5chain is longer than the configured limit"));
    }
    Ok(chain)
}

/// Parse a COSE_Sign1 structure (tagged with 18 or untagged).
pub(crate) fn parse_sign1<'a>(node: &Node<'a>, limits: &Limits) -> PResult<Sign1<'a>> {
    let inner = match &node.value {
        Cbor::Tag(18, inner) => inner.as_ref(),
        _ => node,
    };
    let [protected, unprotected, payload, signature] =
        inner.as_array().ok_or_else(|| malformed("COSE_Sign1 is not an array"))?
    else {
        return Err(malformed("COSE_Sign1 does not have four elements"));
    };
    let protected_bytes = protected.as_bytes().ok_or_else(|| malformed("protected header is not a bstr"))?;
    // A zero-length bstr stands for an empty header map (RFC 9052 section 3).
    let protected_map = if protected_bytes.is_empty() { None } else { Some(cbor::decode(protected_bytes, limits)?) };
    let protected_entries = match &protected_map {
        None => &[][..],
        Some(map) => map.as_map().ok_or_else(|| malformed("protected header is not a map"))?,
    };
    let unprotected_entries = unprotected.as_map().ok_or_else(|| malformed("unprotected header is not a map"))?;

    // No header in use has more than a handful of parameters; the bound
    // keeps the comparison of the two buckets below cheap.
    if protected_entries.len() > MAX_HEADER_PARAMETERS || unprotected_entries.len() > MAX_HEADER_PARAMETERS {
        return Err(Fail::malformed(ReasonCode::LimitExceeded, "a COSE header has more parameters than are read"));
    }
    // A label must not occur in both buckets (RFC 9052 section 3).
    for (key, _) in protected_entries {
        if unprotected_entries.iter().any(|(other, _)| other.value == key.value) {
            return Err(malformed("a header label occurs in both the protected and unprotected bucket"));
        }
    }
    if protected_entries.iter().any(|(k, _)| k.as_int() == Some(LABEL_CRIT)) {
        return Err(Fail::unsupported(
            ReasonCode::UnsupportedCriticalHeader,
            "the COSE header uses \"crit\"; no critical extensions are supported",
        ));
    }
    if unprotected_entries.iter().any(|(k, _)| matches!(k.as_int(), Some(LABEL_CRIT | LABEL_ALG))) {
        return Err(malformed("alg and crit must be in the protected header"));
    }
    let algorithm = protected_map
        .as_ref()
        .and_then(|m| m.get_int(LABEL_ALG))
        .ok_or_else(|| malformed("the protected header has no alg"))?;
    let algorithm = match algorithm.value {
        Cbor::Int(id) => classify(id),
        Cbor::Text(_) => CoseAlgorithm::Unsupported(0),
        _ => return Err(malformed("alg is neither an integer nor a text string")),
    };
    let chain_node =
        unprotected.get_int(LABEL_X5CHAIN).or_else(|| protected_map.as_ref().and_then(|m| m.get_int(LABEL_X5CHAIN)));
    let x5chain = match chain_node {
        Some(node) => x5chain(node, limits)?,
        None => Vec::new(),
    };
    let x5chain_protected = protected_map.as_ref().is_some_and(|m| m.get_int(LABEL_X5CHAIN).is_some());
    let typ_node = protected_map.as_ref().and_then(|m| m.get_int(LABEL_TYP));
    let typ = typ_node.and_then(Node::as_text);
    let typ_content_format = typ_node.and_then(Node::as_int);
    let kid = protected_map.as_ref().and_then(|m| m.get_int(LABEL_KID)).or_else(|| unprotected.get_int(LABEL_KID));
    let kid_is_not_bytes = kid.is_some_and(|kid| kid.as_bytes().is_none());
    let kid = kid.and_then(Node::as_bytes);
    let payload = match &payload.value {
        Cbor::Bytes(bytes) => Some(*bytes),
        Cbor::Null => None,
        _ => return Err(malformed("payload is neither a bstr nor nil")),
    };
    let signature = signature.as_bytes().ok_or_else(|| malformed("signature is not a bstr"))?;
    Ok(Sign1 {
        protected: protected_bytes,
        algorithm,
        x5chain,
        x5chain_protected,
        typ,
        typ_content_format,
        kid,
        kid_is_not_bytes,
        payload,
        signature,
    })
}

/// Public key from a COSE_Key (RFC 9052 section 7), as used for the mdoc
/// device key. `Err` says why the key cannot be used.
pub(crate) fn public_key(key: &Node<'_>) -> Result<PublicKey, ReasonCode> {
    let int = |label| key.get_int(label).and_then(Node::as_int);
    let bytes = |label, len| key.get_int(label).and_then(Node::as_bytes).filter(|b| b.len() == len);
    let (Some(kty), Some(crv)) = (int(1), int(-1)) else {
        return Err(ReasonCode::KeyInvalid);
    };
    let ec = |len| match (bytes(-2, len), key.get_int(-3)) {
        (Some(x), Some(y)) => match y.as_bytes().filter(|y| y.len() == len) {
            Some(y) => Ok((x.to_vec(), y.to_vec())),
            // A boolean y is a compressed point, which is not expanded here.
            None if matches!(y.value, Cbor::Bool(_)) => Err(ReasonCode::KeyTypeUnsupported),
            None => Err(ReasonCode::KeyInvalid),
        },
        _ => Err(ReasonCode::KeyInvalid),
    };
    match (kty, crv) {
        (2, 1) => ec(32).map(|(x, y)| PublicKey::EcP256 { x, y }),
        (2, 2) => ec(48).map(|(x, y)| PublicKey::EcP384 { x, y }),
        (1, 6) => bytes(-2, 32).map(|x| PublicKey::Ed25519(x.to_vec())).ok_or(ReasonCode::KeyInvalid),
        _ => Err(ReasonCode::KeyTypeUnsupported),
    }
}

/// Whether a COSE_Key may verify a signature made with `alg`: its `alg` (3),
/// if present, must name that algorithm, and its `key_ops` (4), if present,
/// must include verify (2).
pub(crate) fn key_permits(key: &Node<'_>, alg: SignatureAlgorithm) -> bool {
    // The original and the fully-specified identifier of each algorithm.
    let labels: [i128; 2] = match alg {
        SignatureAlgorithm::Es256 => [-7, -9],
        SignatureAlgorithm::Es384 => [-35, -51],
        SignatureAlgorithm::Ed25519 => [-8, -19],
        _ => return false,
    };
    let alg_ok = key.get_int(3).is_none_or(|a| a.as_int().is_some_and(|a| labels.contains(&a)));
    let ops_ok =
        key.get_int(4).is_none_or(|ops| ops.as_array().is_some_and(|ops| ops.iter().any(|op| op.as_int() == Some(2))));
    alg_ok && ops_ok
}

/// `Sig_structure` for COSE_Sign1 (RFC 9052 section 4.4):
/// `["Signature1", body_protected, external_aad, payload]`.
pub(crate) fn sig_structure(protected: &[u8], external_aad: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + protected.len() + external_aad.len() + payload.len());
    cbor::write_head(&mut out, 4, 4);
    cbor::write_text(&mut out, "Signature1");
    cbor::write_bytes(&mut out, protected);
    cbor::write_bytes(&mut out, external_aad);
    cbor::write_bytes(&mut out, payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn cose_key_restrictions() {
        let limits = Limits::default();
        let permits = |text: &str, alg| key_permits(&cbor::decode(&hex(text), &limits).unwrap(), alg);
        use SignatureAlgorithm::{Ed25519, Es256, Es384};
        assert!(permits("a10102", Es256), "no restriction");
        assert!(permits("a201020326", Es256), "alg: ES256");
        assert!(permits("a201020328", Es256), "alg: ESP256");
        assert!(!permits("a201020326", Es384), "alg: ES256, used for ES384");
        assert!(!permits("a20102033822", Es256), "alg: ES384, used for ES256");
        assert!(permits("a201010327", Ed25519), "alg: EdDSA");
        assert!(permits("a20102048102", Es256), "key_ops: [verify]");
        assert!(permits("a2010204820102", Es256), "key_ops: [sign, verify]");
        assert!(!permits("a20102048101", Es256), "key_ops: [sign]");
        assert!(!permits("a201020402", Es256), "key_ops is not an array");
        assert!(!permits("a20102036141", Es256), "alg is not an integer");
    }

    #[test]
    fn cose_keys() {
        let limits = Limits::default();
        let x = "11".repeat(32);
        // {1: 2, -1: 1, -2: x, -3: y}
        let p256 = hex(&format!("a401022001215820{x}225820{x}"));
        let node = cbor::decode(&p256, &limits).unwrap();
        assert!(matches!(public_key(&node), Ok(PublicKey::EcP256 { .. })));
        // compressed point: -3 is a boolean
        let compressed = hex(&format!("a401022001215820{x}22f5"));
        assert_eq!(public_key(&cbor::decode(&compressed, &limits).unwrap()), Err(ReasonCode::KeyTypeUnsupported));
        // {1: 1, -1: 6, -2: x}
        let ed = hex(&format!("a3010120062158 20{x}").replace(' ', ""));
        assert!(matches!(public_key(&cbor::decode(&ed, &limits).unwrap()), Ok(PublicKey::Ed25519(_))));
        // short coordinate, missing curve, unknown key type
        let short = hex("a40102200121420000224200 00".replace(' ', "").as_str());
        assert_eq!(public_key(&cbor::decode(&short, &limits).unwrap()), Err(ReasonCode::KeyInvalid));
        assert_eq!(public_key(&cbor::decode(&hex("a10102"), &limits).unwrap()), Err(ReasonCode::KeyInvalid));
        assert_eq!(
            public_key(&cbor::decode(&hex("a201032001"), &limits).unwrap()),
            Err(ReasonCode::KeyTypeUnsupported)
        );
    }

    #[test]
    fn sig_structure_layout() {
        // protected = {1: -7}
        let s = sig_structure(&hex("a10126"), b"", b"hi");
        assert_eq!(s, hex("846a5369676e61747572653143a10126404268 69".replace(' ', "").as_str()));
    }

    #[test]
    fn parses_sign1_and_rejects_bad_headers() {
        let limits = Limits::default();
        // 18([h'a10126', {}, h'6869', h'0000'])
        let ok = hex("d28443a10126a04268694200 00".replace(' ', "").as_str());
        let node = cbor::decode(&ok, &limits).unwrap();
        let sign1 = parse_sign1(&node, &limits).unwrap();
        assert_eq!(sign1.algorithm, CoseAlgorithm::Supported(SignatureAlgorithm::Es256));
        assert_eq!(sign1.payload, Some(&b"hi"[..]));

        // alg only in the unprotected header
        let unprotected_alg = hex("8440a10126426869420000");
        let node = cbor::decode(&unprotected_alg, &limits).unwrap();
        assert_eq!(parse_sign1(&node, &limits).err().unwrap().code, ReasonCode::MalformedCose);

        // crit in the protected header: {1:-7, 2:[1]}
        let crit = hex("8446a2012602810 1a0426869420000".replace(' ', "").as_str());
        let node = cbor::decode(&crit, &limits).unwrap();
        assert_eq!(parse_sign1(&node, &limits).err().unwrap().code, ReasonCode::UnsupportedCriticalHeader);

        // ES512 is recognized as unsupported, not malformed
        let es512 = hex("8444a1013823a0426869420000");
        let node = cbor::decode(&es512, &limits).unwrap();
        assert_eq!(parse_sign1(&node, &limits).unwrap().algorithm, CoseAlgorithm::Unsupported(-36));
    }
}
