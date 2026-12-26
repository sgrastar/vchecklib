//! Cryptographic abstraction. The core builds signature inputs and decides
//! which key and algorithm are acceptable; the actual primitive operations
//! are delegated to a [`CryptoProvider`]. No backend types appear here.

/// Signature algorithms the core can request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// ECDSA P-256 with SHA-256; signature is the fixed-length `r || s`.
    Es256,
    /// ECDSA P-384 with SHA-384; signature is the fixed-length `r || s`.
    Es384,
    /// Pure Ed25519 (RFC 8032).
    Ed25519,
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    Rs256,
    /// RSASSA-PSS with SHA-256 and MGF1-SHA-256, salt length 32.
    Ps256,
}

impl SignatureAlgorithm {
    /// JOSE `alg` name.
    pub fn jose_name(self) -> &'static str {
        match self {
            SignatureAlgorithm::Es256 => "ES256",
            SignatureAlgorithm::Es384 => "ES384",
            SignatureAlgorithm::Ed25519 => "EdDSA",
            SignatureAlgorithm::Rs256 => "RS256",
            SignatureAlgorithm::Ps256 => "PS256",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    Sha256,
    Sha384,
    Sha512,
}

/// A public verification key in backend-neutral form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// Affine coordinates, 32 bytes each, big-endian.
    EcP256 { x: Vec<u8>, y: Vec<u8> },
    /// Affine coordinates, 48 bytes each, big-endian.
    EcP384 { x: Vec<u8>, y: Vec<u8> },
    /// 32-byte Ed25519 public key.
    Ed25519(Vec<u8>),
    /// Big-endian modulus and public exponent without leading zero bytes.
    Rsa { n: Vec<u8>, e: Vec<u8> },
}

/// Minimum accepted RSA modulus size.
pub const MIN_RSA_BITS: usize = 2048;

impl PublicKey {
    /// Whether this key may be used with `alg`. A key of the wrong type or
    /// curve is never tried, whatever the credential header says.
    pub fn supports(&self, alg: SignatureAlgorithm) -> bool {
        matches!(
            (self, alg),
            (PublicKey::EcP256 { .. }, SignatureAlgorithm::Es256)
                | (PublicKey::EcP384 { .. }, SignatureAlgorithm::Es384)
                | (PublicKey::Ed25519(_), SignatureAlgorithm::Ed25519)
                | (PublicKey::Rsa { .. }, SignatureAlgorithm::Rs256 | SignatureAlgorithm::Ps256)
        )
    }

    /// Structural validity: coordinate lengths and minimum RSA size.
    pub fn is_well_formed(&self) -> bool {
        match self {
            PublicKey::EcP256 { x, y } => x.len() == 32 && y.len() == 32,
            PublicKey::EcP384 { x, y } => x.len() == 48 && y.len() == 48,
            PublicKey::Ed25519(k) => k.len() == 32,
            PublicKey::Rsa { n, e } => {
                let bits = match n.first() {
                    Some(first) if *first != 0 => n.len() * 8 - first.leading_zeros() as usize,
                    _ => 0,
                };
                bits >= MIN_RSA_BITS && !e.is_empty() && e[0] != 0 && e.len() <= 8
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// The signature does not verify under the given key.
    InvalidSignature,
    /// The backend does not implement this algorithm.
    UnsupportedAlgorithm,
    /// The backend rejected the key encoding.
    InvalidKey,
}

/// Primitive operations supplied by the host or by `vchecklib-crypto`.
pub trait CryptoProvider: Send + Sync {
    /// Verify `signature` over `message`. `Ok(())` means the signature is valid.
    fn verify(
        &self,
        alg: SignatureAlgorithm,
        key: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError>;

    /// Hash `data`.
    fn digest(&self, alg: HashAlgorithm, data: &[u8]) -> Vec<u8>;

    // The operations below are only needed for OpenID4VP with encrypted
    // responses and signed requests. A backend that does not offer them
    // keeps the defaults; verification is not affected.

    /// A fresh P-256 key pair for one presentation request.
    fn generate_p256(&self) -> Result<P256KeyPair, CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm)
    }

    /// The ECDH shared secret (the x coordinate, 32 bytes) of a P-256
    /// private scalar and a peer's public point. The point must be checked
    /// to be on the curve.
    fn ecdh_p256(&self, private_key: &[u8], peer_x: &[u8], peer_y: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let _ = (private_key, peer_x, peer_y);
        Err(CryptoError::UnsupportedAlgorithm)
    }

    /// Decrypt and authenticate with AES-GCM; the key is 16 or 32 bytes, the
    /// nonce 12, the tag 16. `Err(InvalidSignature)` when the tag is wrong.
    fn aes_gcm_open(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let _ = (key, nonce, aad, ciphertext, tag);
        Err(CryptoError::UnsupportedAlgorithm)
    }

    /// Sign `message` with ECDSA P-256 and SHA-256, the key being a PKCS#8
    /// document. Returns `r || s`, 64 bytes.
    fn sign_es256(&self, pkcs8: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let _ = (pkcs8, message);
        Err(CryptoError::UnsupportedAlgorithm)
    }
}

/// A P-256 key pair: the private scalar and the affine public coordinates,
/// 32 bytes each, big-endian.
#[derive(Clone, PartialEq, Eq)]
pub struct P256KeyPair {
    pub private_key: Vec<u8>,
    pub x: Vec<u8>,
    pub y: Vec<u8>,
}

impl std::fmt::Debug for P256KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("P256KeyPair { private_key: <redacted>, .. }")
    }
}
