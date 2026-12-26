//! The two keys an OpenID4VP verifier needs for HAIP-style requests.
//!
//! - [`EncryptionKey`]: a P-256 key made for one request. Its public half
//!   goes into the request (`client_metadata.jwks`); the wallet encrypts the
//!   response to it (`direct_post.jwt`, ECDH-ES with A128GCM or A256GCM).
//!   The private half is stored in the transaction, because it is needed
//!   exactly once more, when the response arrives.
//! - [`RequestSigner`]: the verifier's long-lived signing key and its X.509
//!   certificate chain, for signed request objects (JAR) with the
//!   `x509_hash` or `x509_san_dns` client identifier prefix.
//!
//! The arithmetic is the [`CryptoProvider`]'s. This module is the JOSE
//! around it: JWE compact parsing, the Concat KDF, JWS assembly.

use serde_json::{json, Map, Value};

use crate::b64;
use crate::crypto::{CryptoError, CryptoProvider, HashAlgorithm, P256KeyPair, PublicKey};
use crate::json;
use crate::openid4vp::RequestError;

fn request_error<T>(message: impl Into<String>) -> Result<T, RequestError> {
    Err(RequestError::new(message))
}

// ---------------------------------------------------------------------------
// Response encryption

/// The key one response is encrypted to.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptionKey {
    kid: String,
    /// `None` once the response was evaluated: the key has done its work,
    /// and what stays stored can no longer decrypt anything.
    private_key: Option<Vec<u8>>,
    x: Vec<u8>,
    y: Vec<u8>,
}

impl std::fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EncryptionKey {{ kid: {:?}, private_key: <redacted> }}", self.kid)
    }
}

impl EncryptionKey {
    /// Wrap a fresh key pair. The key identifier is the RFC 7638 thumbprint.
    pub fn new(pair: P256KeyPair, crypto: &dyn CryptoProvider) -> Result<Self, RequestError> {
        let P256KeyPair { private_key, x, y } = pair;
        if private_key.len() != 32 || x.len() != 32 || y.len() != 32 {
            return request_error("the response encryption key is not a P-256 key");
        }
        let kid = crate::trust::jwk_thumbprint(&PublicKey::EcP256 { x: x.clone(), y: y.clone() }, crypto);
        Ok(EncryptionKey { kid, private_key: Some(private_key), x, y })
    }

    /// Generate a key with the crypto backend.
    pub fn generate(crypto: &dyn CryptoProvider) -> Result<Self, RequestError> {
        let pair = crypto
            .generate_p256()
            .map_err(|_| RequestError::new("the crypto backend cannot generate a response encryption key"))?;
        Self::new(pair, crypto)
    }

    /// The public key as it appears in `client_metadata.jwks`.
    pub(crate) fn public_jwk(&self) -> Value {
        json!({
            "kty": "EC", "crv": "P-256", "x": b64::url_encode(&self.x), "y": b64::url_encode(&self.y),
            "use": "enc", "alg": "ECDH-ES", "kid": self.kid,
        })
    }

    /// RFC 7638 SHA-256 thumbprint, as bytes (for the mdoc handover).
    pub(crate) fn thumbprint(&self) -> Vec<u8> {
        b64::url_decode(&self.kid).unwrap_or_default()
    }

    /// The key identifier: the RFC 7638 thumbprint, base64url. A wallet
    /// puts it into the header of its encrypted response.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Forget the private half.
    pub(crate) fn discard_private_key(&mut self) {
        self.private_key = None;
    }

    pub(crate) fn to_json(&self) -> Value {
        let mut value = json!({"kid": self.kid, "x": b64::url_encode(&self.x), "y": b64::url_encode(&self.y)});
        if let Some(private_key) = &self.private_key {
            value["d"] = json!(b64::url_encode(private_key));
        }
        value
    }

    /// Read a stored key. The store is the verifier's own, so the key
    /// identifier is taken as stored; a wrong one only makes the wallet's
    /// response fail to verify.
    pub(crate) fn from_json(value: &Value) -> Option<Self> {
        let bytes = |name: &str| {
            value
                .get(name)
                .and_then(Value::as_str)
                .and_then(|text| b64::url_decode(text).ok())
                .filter(|b| b.len() == 32)
        };
        let kid =
            value.get("kid").and_then(Value::as_str).filter(|kid| b64::url_decode(kid).is_ok_and(|b| b.len() == 32))?;
        let private_key = match value.get("d") {
            None | Some(Value::Null) => None,
            Some(_) => Some(bytes("d")?),
        };
        Some(EncryptionKey { kid: kid.to_string(), private_key, x: bytes("x")?, y: bytes("y")? })
    }
}

/// `enc` values a response may use.
pub(crate) const ENC_VALUES: [&str; 2] = ["A128GCM", "A256GCM"];

/// RFC 7518 section 4.6.2: the Concat KDF with SHA-256, for the direct key
/// agreement mode, where the algorithm identifier is the `enc` value.
fn concat_kdf(z: &[u8], enc: &str, key_bytes: usize, apu: &[u8], apv: &[u8], crypto: &dyn CryptoProvider) -> Vec<u8> {
    let mut input = Vec::with_capacity(64 + z.len() + apu.len() + apv.len());
    // One round of SHA-256 yields 32 bytes, enough for both key sizes.
    input.extend_from_slice(&1u32.to_be_bytes());
    input.extend_from_slice(z);
    for part in [enc.as_bytes(), apu, apv] {
        input.extend_from_slice(&(part.len() as u32).to_be_bytes());
        input.extend_from_slice(part);
    }
    input.extend_from_slice(&((key_bytes * 8) as u32).to_be_bytes());
    let mut key = crypto.digest(HashAlgorithm::Sha256, &input);
    key.truncate(key_bytes);
    key
}

/// Decrypt a compact JWE made for `key`. `Err` says why, without anything
/// that depends on the plaintext.
pub(crate) fn decrypt(
    jwe: &str,
    key: &EncryptionKey,
    max_depth: usize,
    crypto: &dyn CryptoProvider,
) -> Result<Vec<u8>, &'static str> {
    let parts: Vec<&str> = jwe.trim().split('.').collect();
    let [protected, encrypted_key, iv, ciphertext, tag] = parts.as_slice() else {
        return Err("the response is not a compact JWE");
    };
    let header = b64::url_decode(protected).map_err(|_| "the JWE header is not base64url")?;
    let header = json::parse_object(&header, max_depth).map_err(|_| "the JWE header is not a JSON object")?;
    let text = |name: &str| header.get(name).and_then(Value::as_str);
    if text("alg") != Some("ECDH-ES") {
        return Err("the JWE algorithm is not ECDH-ES");
    }
    let Some(enc) = text("enc").filter(|enc| ENC_VALUES.contains(enc)) else {
        return Err("the JWE content encryption is not A128GCM or A256GCM");
    };
    if header.contains_key("zip") || header.contains_key("crit") {
        return Err("the JWE uses compression or critical header parameters");
    }
    if header.get("kid").is_some_and(|kid| kid.as_str() != Some(key.kid.as_str())) {
        return Err("the JWE was made for another key");
    }
    // Direct key agreement: there is no encrypted key.
    if !encrypted_key.is_empty() {
        return Err("the JWE carries an encrypted key, which ECDH-ES does not use");
    }
    let epk = header.get("epk").and_then(Value::as_object).ok_or("the JWE has no ephemeral public key")?;
    let member = |name: &str| epk.get(name).and_then(Value::as_str);
    if member("kty") != Some("EC") || member("crv") != Some("P-256") {
        return Err("the ephemeral public key is not a P-256 key");
    }
    // RFC 7518 4.6.1.1: only public key parameters.
    if epk.contains_key("d") {
        return Err("the ephemeral public key carries a private key");
    }
    let coordinate = |name: &str| member(name).and_then(|text| b64::url_decode(text).ok()).filter(|b| b.len() == 32);
    let (Some(x), Some(y)) = (coordinate("x"), coordinate("y")) else {
        return Err("the ephemeral public key is malformed");
    };
    let party = |name: &str| match header.get(name) {
        None => Ok(Vec::new()),
        Some(Value::String(text)) => b64::url_decode(text).map_err(|_| "apu or apv is not base64url"),
        Some(_) => Err("apu or apv is not a string"),
    };
    let (apu, apv) = (party("apu")?, party("apv")?);
    let decode = |part: &str, what| b64::url_decode(part).map_err(|_| what);
    let iv = decode(iv, "the JWE initialization vector is not base64url")?;
    let tag = decode(tag, "the JWE authentication tag is not base64url")?;
    let ciphertext = decode(ciphertext, "the JWE ciphertext is not base64url")?;
    if iv.len() != 12 || tag.len() != 16 {
        return Err("the JWE initialization vector or authentication tag has the wrong length");
    }

    let Some(private_key) = &key.private_key else {
        return Err("the key of this transaction was discarded when its response was evaluated");
    };
    let z = crypto.ecdh_p256(private_key, &x, &y).map_err(|error| match error {
        CryptoError::UnsupportedAlgorithm => "the crypto backend cannot decrypt responses",
        _ => "the ephemeral public key is not a point on P-256",
    })?;
    let content_key = concat_kdf(&z, enc, if enc == "A128GCM" { 16 } else { 32 }, &apu, &apv, crypto);
    crypto
        .aes_gcm_open(&content_key, &iv, protected.as_bytes(), &ciphertext, &tag)
        .map_err(|_| "the response was not encrypted to the key of this transaction, or was altered")
}

// ---------------------------------------------------------------------------
// Request signing

/// The verifier's request signing key (ECDSA P-256) and certificate chain.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestSigner {
    pkcs8: Vec<u8>,
    /// DER, leaf first, without the trust anchor.
    certificates: Vec<Vec<u8>>,
}

impl std::fmt::Debug for RequestSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RequestSigner {{ certificates: {}, key: <redacted> }}", self.certificates.len())
    }
}

const X509_HASH_PREFIX: &str = "x509_hash:";
const X509_SAN_DNS_PREFIX: &str = "x509_san_dns:";

fn pem_blocks(text: &str, label: &str) -> Result<Vec<Vec<u8>>, RequestError> {
    let (begin, end) = (format!("-----BEGIN {label}-----"), format!("-----END {label}-----"));
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        let body = &rest[start + begin.len()..];
        let Some(stop) = body.find(&end) else { return request_error(format!("unterminated PEM block {label}")) };
        let base64: String = body[..stop].chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let Ok(der) = b64::std_decode(&base64) else { return request_error(format!("invalid PEM block {label}")) };
        blocks.push(der);
        rest = &body[stop + end.len()..];
    }
    Ok(blocks)
}

fn std_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = u32::from(chunk[0]) << 16
            | u32::from(*chunk.get(1).unwrap_or(&0)) << 8
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for (index, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if index <= chunk.len() {
                out.push(TABLE[(n >> shift) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

impl RequestSigner {
    /// A PKCS#8 private key (ECDSA P-256) and the certificate chain in DER,
    /// leaf first. Leave the trust anchor out of the chain.
    pub fn from_der(pkcs8: Vec<u8>, certificates: Vec<Vec<u8>>) -> Result<Self, RequestError> {
        if certificates.is_empty() || certificates.len() > 8 || certificates.iter().any(Vec::is_empty) {
            return request_error("the request signer needs a chain of one to eight certificates, leaf first");
        }
        if pkcs8.is_empty() {
            return request_error("the request signing key is empty");
        }
        Ok(RequestSigner { pkcs8, certificates })
    }

    /// The same from PEM text: one `PRIVATE KEY` block (PKCS#8, not
    /// encrypted) and one or more `CERTIFICATE` blocks, leaf first. Both may
    /// be in the same text.
    pub fn from_pem(key: &str, certificates: &str) -> Result<Self, RequestError> {
        if key.contains("-----BEGIN EC PRIVATE KEY-----") {
            return request_error(
                "the request signing key is in SEC1 form; convert it to PKCS#8: \
                 openssl pkcs8 -topk8 -nocrypt -in key.pem -out key.pkcs8.pem",
            );
        }
        if key.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
            return request_error("the request signing key is encrypted; decrypt it before handing it to the verifier");
        }
        let mut keys = pem_blocks(key, "PRIVATE KEY")?;
        if keys.len() != 1 {
            return request_error("expected exactly one PEM block PRIVATE KEY");
        }
        Self::from_der(keys.remove(0), pem_blocks(certificates, "CERTIFICATE")?)
    }

    /// The `x509_hash` client identifier of this signer: the prefix and the
    /// base64url SHA-256 hash of the leaf certificate.
    pub fn client_id(&self, crypto: &dyn CryptoProvider) -> String {
        format!("{X509_HASH_PREFIX}{}", b64::url_encode(&crypto.digest(HashAlgorithm::Sha256, &self.certificates[0])))
    }

    /// Check that the key signs, and that it belongs to the leaf
    /// certificate, which must not be issued to itself (HAIP 1.0, section 5,
    /// rules out self-signed certificates). Needs the `x509` feature.
    pub fn check(&self, crypto: &dyn CryptoProvider) -> Result<(), RequestError> {
        let probe = b"vchecklib request signer check";
        let signature = crypto.sign_es256(&self.pkcs8, probe).map_err(|error| match error {
            CryptoError::UnsupportedAlgorithm => RequestError::new("the crypto backend cannot sign requests"),
            _ => RequestError::new("the request signing key is not a PKCS#8 ECDSA P-256 private key"),
        })?;
        #[cfg(feature = "x509")]
        {
            use crate::crypto::SignatureAlgorithm;
            let leaf = crate::x509::parse(&self.certificates[0])
                .map_err(|_| RequestError::new("the leaf certificate of the request signer cannot be parsed"))?;
            let Ok(key) = &leaf.key else {
                return request_error("the leaf certificate of the request signer has an unsupported key");
            };
            if crypto.verify(SignatureAlgorithm::Es256, key, probe, &signature).is_err() {
                return request_error("the request signing key does not belong to the leaf certificate");
            }
            if leaf.is_self_issued() {
                return request_error("the leaf certificate of the request signer is self-signed; wallets reject that");
            }
        }
        #[cfg(not(feature = "x509"))]
        {
            let _ = signature;
            request_error("signing requests needs the `x509` feature, to check the signer's certificate")
        }
        #[cfg(feature = "x509")]
        Ok(())
    }

    /// Whether this signer may sign for `client_id`: with `x509_hash`, the
    /// identifier is the hash of the leaf certificate; with `x509_san_dns`,
    /// one of its DNS names.
    pub fn matches(&self, client_id: &str, crypto: &dyn CryptoProvider) -> Result<(), RequestError> {
        if client_id.starts_with(X509_HASH_PREFIX) && client_id != self.client_id(crypto) {
            return request_error("the x509_hash client identifier is not the hash of the signer's leaf certificate");
        }
        // 5.9.3: the name must be a dNSName of the leaf certificate.
        #[cfg(feature = "x509")]
        if let Some(name) = san_dns_name(client_id) {
            let names = crate::x509::dns_names(&self.certificates[0]).unwrap_or_default();
            if !names.iter().any(|candidate| candidate.eq_ignore_ascii_case(name)) {
                return request_error(
                    "the x509_san_dns client identifier is not a DNS name (subjectAltName) of the signer's leaf certificate",
                );
            }
        }
        Ok(())
    }

    /// A signed request object: a JWS with `typ` `oauth-authz-req+jwt`, the
    /// certificate chain in `x5c`, and `claims` as its payload.
    pub(crate) fn sign(
        &self,
        claims: &Map<String, Value>,
        crypto: &dyn CryptoProvider,
    ) -> Result<String, RequestError> {
        let chain: Vec<String> = self.certificates.iter().map(|der| std_encode(der)).collect();
        let header = json!({"alg": "ES256", "typ": "oauth-authz-req+jwt", "x5c": chain});
        let input = format!(
            "{}.{}",
            b64::url_encode(header.to_string().as_bytes()),
            b64::url_encode(Value::Object(claims.clone()).to_string().as_bytes())
        );
        let signature = crypto
            .sign_es256(&self.pkcs8, input.as_bytes())
            .map_err(|_| RequestError::new("the request object could not be signed"))?;
        Ok(format!("{input}.{}", b64::url_encode(&signature)))
    }
}

/// Whether a client identifier demands a signed request.
pub(crate) fn needs_signature(client_id: &str) -> bool {
    ["x509_hash:", "x509_san_dns:", "decentralized_identifier:", "verifier_attestation:", "openid_federation:"]
        .iter()
        .any(|prefix| client_id.starts_with(prefix))
}

/// The DNS name of an `x509_san_dns` client identifier.
pub(crate) fn san_dns_name(client_id: &str) -> Option<&str> {
    client_id.strip_prefix(X509_SAN_DNS_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No real hash: the core has none. Enough for shapes and error paths;
    /// decryption itself is tested with the default backend, against
    /// responses encrypted independently (test-vectors/openid4vp).
    struct Sha256Only;
    impl CryptoProvider for Sha256Only {
        fn verify(
            &self,
            _: crate::crypto::SignatureAlgorithm,
            _: &PublicKey,
            _: &[u8],
            _: &[u8],
        ) -> Result<(), CryptoError> {
            Err(CryptoError::UnsupportedAlgorithm)
        }
        fn digest(&self, _: HashAlgorithm, data: &[u8]) -> Vec<u8> {
            vec![data.len() as u8; 32]
        }
    }

    #[test]
    fn standard_base64() {
        for (plain, encoded) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg==")] {
            assert_eq!(std_encode(plain.as_bytes()), encoded);
        }
    }

    #[test]
    fn pem_and_signer_shape() {
        let pem = "-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n\
                   -----BEGIN CERTIFICATE-----\nBAUG\n-----END CERTIFICATE-----\n";
        let signer = RequestSigner::from_pem(pem, pem).unwrap();
        assert_eq!(signer.certificates, [vec![4, 5, 6]]);
        assert!(!format!("{signer:?}").contains("1, 2, 3"));
        assert!(signer.client_id(&Sha256Only).starts_with("x509_hash:"));
        assert!(RequestSigner::from_pem("-----BEGIN EC PRIVATE KEY-----", pem).is_err());
        assert!(RequestSigner::from_pem(pem, "no certificates").is_err());
        assert!(RequestSigner::from_pem("-----BEGIN PRIVATE KEY-----\nAQID", pem).is_err());
    }

    #[test]
    fn malformed_jwe_is_refused_before_any_key_operation() {
        let pair = P256KeyPair { private_key: vec![1; 32], x: vec![2; 32], y: vec![3; 32] };
        let key = EncryptionKey::new(pair, &Sha256Only).unwrap();
        assert!(!format!("{key:?}").contains("1, 1"));
        let mut spent = key.clone();
        spent.discard_private_key();
        assert!(spent.to_json().get("d").is_none());
        assert_eq!(EncryptionKey::from_json(&spent.to_json()), Some(spent.clone()));
        assert_eq!(EncryptionKey::from_json(&key.to_json()), Some(key.clone()));
        let mut altered = key.to_json();
        altered["d"] = json!("AQID");
        assert_eq!(EncryptionKey::from_json(&altered), None);
        let header = |value: Value| b64::url_encode(value.to_string().as_bytes());
        let epk = json!({"kty": "EC", "crv": "P-256", "x": b64::url_encode(&[2; 32]), "y": b64::url_encode(&[3; 32])});
        let good = json!({"alg": "ECDH-ES", "enc": "A256GCM", "epk": epk});
        let with = |name: &str, value: Value| {
            let mut header = good.clone();
            header[name] = value;
            header
        };
        let iv = b64::url_encode(&[0; 12]);
        let tag = b64::url_encode(&[0; 16]);
        let cases = [
            ("a.b.c".to_string(), "compact"),
            (format!("{}..{iv}.AAAA.{tag}", header(with("alg", json!("RSA-OAEP")))), "ECDH-ES"),
            (format!("{}..{iv}.AAAA.{tag}", header(with("enc", json!("A128CBC-HS256")))), "A128GCM"),
            (format!("{}..{iv}.AAAA.{tag}", header(with("zip", json!("DEF")))), "compression"),
            (format!("{}..{iv}.AAAA.{tag}", header(with("kid", json!("someone-else")))), "another key"),
            (format!("{}.AAAA.{iv}.AAAA.{tag}", header(good.clone())), "encrypted key"),
            (format!("{}..{iv}.AAAA.{tag}", header(with("epk", json!({"kty": "OKP"})))), "P-256"),
            (
                format!("{}..{iv}.AAAA.{tag}", header(with("epk", json!({"kty": "EC", "crv": "P-256", "d": "AA"})))),
                "private key",
            ),
            (format!("{}..AAAA.AAAA.{tag}", header(good.clone())), "wrong length"),
            // The backend of this test cannot do ECDH: reached only by a well-formed JWE.
            (format!("{}..{iv}.AAAA.{tag}", header(good.clone())), "backend"),
        ];
        for (jwe, expected) in cases {
            let error = decrypt(&jwe, &key, 8, &Sha256Only).unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }
}
