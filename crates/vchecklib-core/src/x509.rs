//! Certificates from `x5c` (JOSE) and `x5chain` (COSE).
//!
//! Without trust anchors only the leaf's subject public key and descriptive
//! fields are used, and the report says the chain was not validated.
//!
//! With caller-supplied trust anchors the chain is validated up to one of
//! them: signatures, validity periods, name chaining, `basicConstraints`,
//! `keyUsage` and path length. Not performed: revocation (CRL / OCSP), name
//! constraints, policy processing and any profile-specific rule (for example
//! the ISO 18013-5 IACA profile). A certificate with a critical extension
//! outside the small set handled here makes the chain unsupported rather than
//! valid.

use crate::crypto::{CryptoError, CryptoProvider, PublicKey, SignatureAlgorithm};
use crate::error::{Fail, PResult};
use crate::report::{CertificateInfo, ReasonCode};
use x509_cert::der::asn1::{ObjectIdentifier, UintRef};
use x509_cert::der::{Decode, Encode, Reader, SliceReader};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{AuthorityKeyIdentifier, BasicConstraints, KeyUsage, SubjectAltName, SubjectKeyIdentifier};
use x509_cert::Certificate;

const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_P256: &str = "1.2.840.10045.3.1.7";
const OID_P384: &str = "1.3.132.0.34";
const OID_ED25519: &str = "1.3.101.112";
const OID_RSA: &str = "1.2.840.113549.1.1.1";

const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";

/// Extensions that may be marked critical without making the chain
/// unsupported: basicConstraints and keyUsage are enforced; extKeyUsage and
/// the alternative names carry no rule that `inspect` evaluates.
const HANDLED_CRITICAL: [&str; 5] = ["2.5.29.19", "2.5.29.15", "2.5.29.37", "2.5.29.17", "2.5.29.18"];

/// A parsed certificate with what path validation needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedCertificate {
    /// `Err` carries the reason the key cannot be used (unsupported type or malformed).
    pub key: Result<PublicKey, ReasonCode>,
    pub info: CertificateInfo,
    der: Vec<u8>,
    /// The `tbsCertificate` exactly as received: the signed bytes.
    tbs: Vec<u8>,
    subject: Vec<u8>,
    issuer: Vec<u8>,
    signature_algorithm: String,
    signature: Vec<u8>,
    /// `Some(path_len)` when basicConstraints marks a CA.
    ca: Option<Option<u8>>,
    /// keyUsage `keyCertSign`, when the extension is present.
    key_cert_sign: Option<bool>,
    /// keyUsage `digitalSignature`, when the extension is present.
    digital_signature: Option<bool>,
    unhandled_critical_extension: bool,
    /// `keyIdentifier` of the authorityKeyIdentifier extension, when it has one.
    pub authority_key_id: Option<Vec<u8>>,
    /// The subjectKeyIdentifier extension, when present.
    subject_key_id: Option<Vec<u8>>,
}

impl ParsedCertificate {
    /// Subject and issuer are the same name (RFC 5280 "self-issued"), which
    /// every self-signed certificate is.
    pub(crate) fn is_self_issued(&self) -> bool {
        self.subject == self.issuer
    }
}

/// The `dNSName` entries of a certificate's subjectAltName extension.
/// `None`: the certificate or the extension cannot be read.
pub(crate) fn dns_names(der: &[u8]) -> Option<Vec<String>> {
    let certificate = Certificate::from_der(der).ok()?;
    let names = certificate.tbs_certificate().get_extension::<SubjectAltName>().ok()?;
    Some(
        names
            .map(|(_, names)| names.0)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|name| match name {
                GeneralName::DnsName(name) => Some(name.to_string()),
                _ => None,
            })
            .collect(),
    )
}

fn malformed(detail: &str) -> Fail {
    Fail::malformed(ReasonCode::MalformedCertificate, detail)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn ec_point(bits: &[u8], coordinate_len: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    if bits.len() != 1 + 2 * coordinate_len || bits[0] != 0x04 {
        return None;
    }
    Some((bits[1..1 + coordinate_len].to_vec(), bits[1 + coordinate_len..].to_vec()))
}

/// Two DER INTEGERs in a SEQUENCE, without leading zero bytes.
fn two_integers(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut reader = SliceReader::new(der).ok()?;
    let pair = reader
        .sequence(|seq| {
            let a = UintRef::decode(seq)?;
            let b = UintRef::decode(seq)?;
            Ok::<_, x509_cert::der::Error>((a.as_bytes().to_vec(), b.as_bytes().to_vec()))
        })
        .ok()?;
    reader.finish().ok()?;
    Some(pair)
}

/// Header length and content length of the DER element at the start of `data`.
fn der_element(data: &[u8]) -> Option<(usize, usize)> {
    let first = *data.get(1)?;
    let (header, length) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let bytes = data.get(2..2 + count)?;
        (2 + count, bytes.iter().fold(0usize, |acc, b| (acc << 8) | usize::from(*b)))
    };
    (data.len() >= header.checked_add(length)?).then_some((header, length))
}

/// The encoded `tbsCertificate` inside an encoded `Certificate`.
fn raw_tbs(der: &[u8]) -> Option<&[u8]> {
    let (header, length) = der_element(der)?;
    if der[0] != 0x30 || header + length != der.len() {
        return None;
    }
    let content = &der[header..];
    let (tbs_header, tbs_length) = der_element(content)?;
    (content[0] == 0x30).then(|| &content[..tbs_header + tbs_length])
}

/// Parse a DER certificate.
pub(crate) fn parse(der: &[u8]) -> PResult<ParsedCertificate> {
    let cert = Certificate::from_der(der).map_err(|_| malformed("certificate is not valid DER X.509"))?;
    let tbs = cert.tbs_certificate();
    let spki = tbs.subject_public_key_info();
    let algorithm = spki.algorithm.oid.to_string();
    let bits = spki.subject_public_key.raw_bytes();

    let key = match algorithm.as_str() {
        OID_EC_PUBLIC_KEY => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
                .map(|oid| oid.to_string());
            match curve.as_deref() {
                Some(OID_P256) => {
                    ec_point(bits, 32).map(|(x, y)| PublicKey::EcP256 { x, y }).ok_or(ReasonCode::KeyInvalid)
                }
                Some(OID_P384) => {
                    ec_point(bits, 48).map(|(x, y)| PublicKey::EcP384 { x, y }).ok_or(ReasonCode::KeyInvalid)
                }
                Some(_) => Err(ReasonCode::KeyTypeUnsupported),
                None => Err(ReasonCode::KeyInvalid),
            }
        }
        OID_ED25519 => {
            if bits.len() == 32 {
                Ok(PublicKey::Ed25519(bits.to_vec()))
            } else {
                Err(ReasonCode::KeyInvalid)
            }
        }
        OID_RSA => two_integers(bits).map(|(n, e)| PublicKey::Rsa { n, e }).ok_or(ReasonCode::KeyInvalid),
        _ => Err(ReasonCode::KeyTypeUnsupported),
    };

    if tbs.signature() != cert.signature_algorithm() {
        return Err(malformed("the certificate names two different signature algorithms"));
    }
    let basic = tbs
        .get_extension::<BasicConstraints>()
        .map_err(|_| malformed("the certificate has a malformed basicConstraints extension"))?;
    let usage =
        tbs.get_extension::<KeyUsage>().map_err(|_| malformed("the certificate has a malformed keyUsage extension"))?;
    let unhandled_critical_extension = tbs.extensions().is_some_and(|extensions| {
        extensions.iter().any(|e| e.critical && !HANDLED_CRITICAL.contains(&e.extn_id.to_string().as_str()))
    });
    let name = |name: &x509_cert::name::Name| name.to_der().map_err(|_| malformed("a certificate name is malformed"));

    let validity = tbs.validity();
    let info = CertificateInfo {
        subject: tbs.subject().to_string(),
        issuer: tbs.issuer().to_string(),
        not_before: validity.not_before.to_unix_duration().as_secs() as i64,
        not_after: validity.not_after.to_unix_duration().as_secs() as i64,
        serial_hex: hex(tbs.serial_number().as_bytes()),
        chain_validated: false,
    };
    Ok(ParsedCertificate {
        key,
        info,
        der: der.to_vec(),
        tbs: raw_tbs(der).ok_or_else(|| malformed("certificate is not valid DER X.509"))?.to_vec(),
        subject: name(tbs.subject())?,
        issuer: name(tbs.issuer())?,
        signature_algorithm: cert.signature_algorithm().oid.to_string(),
        signature: cert.signature().raw_bytes().to_vec(),
        ca: basic.and_then(|(_, b)| b.ca.then_some(b.path_len_constraint)),
        key_cert_sign: usage.as_ref().map(|(_, u)| u.key_cert_sign()),
        digital_signature: usage.as_ref().map(|(_, u)| u.digital_signature()),
        unhandled_critical_extension,
        // Neither is needed to validate a path, so one that cannot be read
        // is treated as absent instead of making the certificate unusable.
        authority_key_id: tbs
            .get_extension::<AuthorityKeyIdentifier>()
            .ok()
            .flatten()
            .and_then(|(_, aki)| aki.key_identifier)
            .map(|id| id.as_bytes().to_vec())
            .filter(|id| !id.is_empty()),
        subject_key_id: tbs
            .get_extension::<SubjectKeyIdentifier>()
            .ok()
            .flatten()
            .map(|(_, ski)| ski.0.as_bytes().to_vec())
            .filter(|id| !id.is_empty()),
    })
}

/// A certificate the caller trusts: a root (or intermediate) CA whose
/// signature ends a chain, or a signer certificate pinned as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchor(ParsedCertificate);

/// Why a trust anchor was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustAnchorError {
    /// Not a DER or PEM X.509 certificate.
    Malformed,
    /// The certificate's public key is of a type this build does not verify with.
    UnsupportedKey,
}

impl std::fmt::Display for TrustAnchorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TrustAnchorError::Malformed => "not a valid X.509 certificate",
            TrustAnchorError::UnsupportedKey => "the certificate carries an unsupported or malformed public key",
        })
    }
}

impl std::error::Error for TrustAnchorError {}

const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

impl TrustAnchor {
    /// Parse one DER-encoded certificate.
    pub fn from_der(der: &[u8]) -> Result<Self, TrustAnchorError> {
        let parsed = parse(der).map_err(|_| TrustAnchorError::Malformed)?;
        if !parsed.key.as_ref().is_ok_and(PublicKey::is_well_formed) {
            return Err(TrustAnchorError::UnsupportedKey);
        }
        Ok(TrustAnchor(parsed))
    }

    /// Parse a file that holds either one DER certificate or one or more PEM
    /// `CERTIFICATE` blocks.
    pub fn from_pem_or_der(bytes: &[u8]) -> Result<Vec<Self>, TrustAnchorError> {
        let text = match std::str::from_utf8(bytes) {
            Ok(text) if text.contains(PEM_BEGIN) => text,
            _ => return Ok(vec![Self::from_der(bytes)?]),
        };
        let mut anchors = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find(PEM_BEGIN) {
            let body = &rest[start + PEM_BEGIN.len()..];
            let end = body.find(PEM_END).ok_or(TrustAnchorError::Malformed)?;
            let base64: String = body[..end].chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let der = crate::b64::std_decode(&base64).map_err(|_| TrustAnchorError::Malformed)?;
            anchors.push(Self::from_der(&der)?);
            rest = &body[end + PEM_END.len()..];
        }
        Ok(anchors)
    }

    /// The certificate subject, as a distinguished-name string.
    pub fn subject(&self) -> &str {
        &self.0.info.subject
    }

    /// The authority key identifier that certificates accepted through this
    /// anchor carry (DCQL `trusted_authorities` of type `aki`): for a CA the
    /// identifier of its own key, which the certificates it issues name; for
    /// a pinned signer certificate the one it names itself. `None` when the
    /// certificate does not state it, so that no such value can be given.
    pub(crate) fn authority_key_id(&self) -> Option<&[u8]> {
        if self.0.ca.is_some() {
            self.0.subject_key_id.as_deref()
        } else {
            self.0.authority_key_id.as_deref()
        }
    }
}

/// Result of looking for a path from an embedded chain to a trust anchor.
#[derive(Debug)]
pub(crate) enum ChainOutcome {
    /// A valid path to a trust anchor exists: the position of the anchor,
    /// and how many certificates of the chain, from the leaf, form the path.
    Trusted(usize, usize),
    /// The chain is consistent as far as it goes but reaches no trust anchor.
    NotAnchored,
    /// The chain breaks a rule: a definite failure.
    Invalid(ReasonCode, &'static str),
    /// The chain needs something this build does not implement.
    Unsupported(&'static str),
}

enum Link {
    Ok,
    BadSignature,
    Unsupported,
}

/// Whether `child` is signed by `key`.
fn signed_by(child: &ParsedCertificate, key: &PublicKey, crypto: &dyn CryptoProvider) -> Link {
    let pad = |bytes: Vec<u8>, len: usize| (bytes.len() <= len).then(|| [vec![0; len - bytes.len()], bytes].concat());
    let ecdsa = |len: usize| {
        let (r, s) = two_integers(&child.signature)?;
        Some([pad(r, len)?, pad(s, len)?].concat())
    };
    let (alg, signature) = match (child.signature_algorithm.as_str(), key) {
        (OID_ECDSA_SHA256, PublicKey::EcP256 { .. }) => (SignatureAlgorithm::Es256, ecdsa(32)),
        (OID_ECDSA_SHA384, PublicKey::EcP384 { .. }) => (SignatureAlgorithm::Es384, ecdsa(48)),
        (OID_ED25519, PublicKey::Ed25519(_)) => (SignatureAlgorithm::Ed25519, Some(child.signature.clone())),
        (OID_SHA256_WITH_RSA, PublicKey::Rsa { .. }) => (SignatureAlgorithm::Rs256, Some(child.signature.clone())),
        // A known algorithm with a key of another type cannot verify.
        (OID_ECDSA_SHA256 | OID_ECDSA_SHA384, PublicKey::Ed25519(_) | PublicKey::Rsa { .. })
        | (OID_ED25519 | OID_SHA256_WITH_RSA, _) => return Link::BadSignature,
        _ => return Link::Unsupported,
    };
    let Some(signature) = signature else {
        return Link::BadSignature;
    };
    match crypto.verify(alg, key, &child.tbs, &signature) {
        Ok(()) => Link::Ok,
        Err(CryptoError::UnsupportedAlgorithm) => Link::Unsupported,
        Err(CryptoError::InvalidSignature | CryptoError::InvalidKey) => Link::BadSignature,
    }
}

/// Rules for a certificate that issued another one, with `below`
/// non-self-issued CA certificates between it and the leaf.
fn may_issue(issuer: &ParsedCertificate, below: usize) -> Result<(), &'static str> {
    let Some(path_len) = issuer.ca else {
        return Err("a certificate that issued another one is not a CA (basicConstraints)");
    };
    if issuer.key_cert_sign == Some(false) {
        return Err("a certificate that issued another one lacks the keyCertSign key usage");
    }
    if path_len.is_some_and(|max| below > usize::from(max)) {
        return Err("the chain is longer than a CA's pathLenConstraint allows");
    }
    Ok(())
}

/// Rules for a path whose signatures and names were already checked: `path`
/// is leaf first, and `anchor` issued its last certificate (`None` when that
/// certificate is itself a trust anchor).
fn check_path(
    path: &[ParsedCertificate],
    anchor: Option<&ParsedCertificate>,
    anchor_index: usize,
    now: i64,
    skew: i64,
) -> ChainOutcome {
    // The key of the first certificate signed a credential, a presentation
    // or a status list: a keyUsage that leaves digitalSignature out forbids
    // that (RFC 5280 section 4.2.1.3).
    if path.first().is_some_and(|leaf| leaf.digital_signature == Some(false)) {
        return ChainOutcome::Invalid(
            ReasonCode::CertificateChainInvalid,
            "the signing certificate lacks the digitalSignature key usage",
        );
    }
    // pathLenConstraint counts the intermediate certificates that are not
    // self-issued (RFC 5280 section 4.2.1.9). The leaf is not an intermediate.
    let mut below = 0;
    for (index, issuer) in path.iter().enumerate().skip(1).chain(anchor.map(|a| (path.len(), a))) {
        if let Err(detail) = may_issue(issuer, below) {
            return ChainOutcome::Invalid(ReasonCode::CertificateChainInvalid, detail);
        }
        if index < path.len() && issuer.subject != issuer.issuer {
            below += 1;
        }
    }
    for cert in path.iter().chain(anchor) {
        if now.saturating_add(skew) < cert.info.not_before {
            return ChainOutcome::Invalid(
                ReasonCode::CertificateNotYetValid,
                "a certificate in the chain is not yet valid",
            );
        }
        if now.saturating_sub(skew) > cert.info.not_after {
            return ChainOutcome::Invalid(ReasonCode::CertificateExpired, "a certificate in the chain has expired");
        }
    }
    // This includes the anchor: a constraint it states (name constraints, for
    // example) binds the whole path and must not be silently ignored.
    if path.iter().chain(anchor).any(|cert| cert.unhandled_critical_extension) {
        return ChainOutcome::Unsupported("a certificate in the chain has a critical extension that is not processed");
    }
    ChainOutcome::Trusted(anchor_index, path.len())
}

/// Find and validate a path from the leaf of `chain` (leaf first, each
/// certificate issued by the next) to one of `anchors`, as of `now`.
///
/// The path ends at the first certificate that is an anchor or was issued by
/// one; certificates after it are not part of the path and are ignored. When
/// several anchors issued that certificate (a renewed root, say), any one
/// that yields a valid path is enough.
pub(crate) fn validate_chain(
    chain: &[ParsedCertificate],
    anchors: &[TrustAnchor],
    now: i64,
    skew: i64,
    crypto: &dyn CryptoProvider,
) -> ChainOutcome {
    let invalid = |detail| ChainOutcome::Invalid(ReasonCode::CertificateChainInvalid, detail);
    let mut unsupported = None;

    for (index, cert) in chain.iter().enumerate() {
        let path = &chain[..=index];
        if let Some(pinned) = anchors.iter().position(|a| a.0.der == cert.der) {
            return check_path(path, None, pinned, now, skew);
        }
        // With no valid path, report the most definite problem, so that the
        // order of the anchors does not change the answer.
        let rank = |outcome: &ChainOutcome| match outcome {
            ChainOutcome::Invalid(ReasonCode::CertificateChainInvalid, _) => 0,
            ChainOutcome::Invalid(ReasonCode::CertificateExpired, _) => 1,
            ChainOutcome::Invalid(..) => 2,
            _ => 3,
        };
        let mut first_problem: Option<ChainOutcome> = None;
        for (anchor_index, anchor) in anchors.iter().enumerate().filter(|(_, a)| a.0.subject == cert.issuer) {
            let Ok(key) = &anchor.0.key else { continue };
            match signed_by(cert, key, crypto) {
                Link::Ok => match check_path(path, Some(&anchor.0), anchor_index, now, skew) {
                    trusted @ ChainOutcome::Trusted(..) => return trusted,
                    problem if first_problem.as_ref().is_none_or(|kept| rank(&problem) < rank(kept)) => {
                        first_problem = Some(problem);
                    }
                    _ => {}
                },
                Link::Unsupported => unsupported = Some("a certificate signature algorithm is not supported"),
                Link::BadSignature => {}
            }
        }
        if let Some(problem) = first_problem {
            return problem;
        }
        let Some(next) = chain.get(index + 1) else { break };
        if next.subject != cert.issuer {
            return invalid("the embedded certificates do not form a chain: an issuer name does not match");
        }
        match &next.key {
            Ok(key) => match signed_by(cert, key, crypto) {
                Link::Ok => {}
                Link::BadSignature => return invalid("a certificate in the chain is not signed by the next one"),
                Link::Unsupported => {
                    return ChainOutcome::Unsupported("a certificate signature algorithm is not supported")
                }
            },
            Err(_) => return ChainOutcome::Unsupported("a certificate in the chain carries an unsupported key"),
        }
    }
    match unsupported {
        Some(detail) => ChainOutcome::Unsupported(detail),
        None => ChainOutcome::NotAnchored,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_elements() {
        assert_eq!(der_element(&[0x30, 0x02, 0, 0]), Some((2, 2)));
        assert_eq!(der_element(&[0x30, 0x81, 0x02, 0, 0]), Some((3, 2)));
        assert_eq!(der_element(&[0x30, 0x03, 0, 0]), None, "content shorter than declared");
        assert_eq!(der_element(&[0x30, 0x80]), None, "indefinite length");
        assert_eq!(der_element(&[0x30, 0x85, 1, 1, 1, 1, 1]), None);
        assert_eq!(raw_tbs(&[0x30, 0x04, 0x30, 0x02, 1, 2]), Some(&[0x30, 0x02, 1, 2][..]));
        assert_eq!(raw_tbs(&[0x30, 0x04, 0x30, 0x02, 1, 2, 9]), None, "trailing bytes");
    }

    #[test]
    fn trust_anchor_input() {
        assert_eq!(TrustAnchor::from_der(b"nope"), Err(TrustAnchorError::Malformed));
        assert_eq!(
            TrustAnchor::from_pem_or_der(b"-----BEGIN CERTIFICATE-----\nAAAA\n"),
            Err(TrustAnchorError::Malformed)
        );
    }
}
