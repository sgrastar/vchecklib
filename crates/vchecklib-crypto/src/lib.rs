//! Default [`CryptoProvider`] for vchecklib, backed by `ring`.
//!
//! This crate contains no cryptographic algorithms of its own. It only maps
//! the backend-neutral types of `vchecklib-core` onto `ring` primitives, and
//! onto `p256` for the one operation `ring` does not offer: ECDH with a key
//! that is stored between an OpenID4VP request and its response.

#![forbid(unsafe_code)]

use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use ring::rand::SecureRandom;
use ring::{aead, digest, signature};
use vchecklib_core::{CryptoError, CryptoProvider, HashAlgorithm, P256KeyPair, PublicKey, SignatureAlgorithm};

/// Signature verification and hashing through `ring`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RingProvider;

fn uncompressed_point(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut point = Vec::with_capacity(1 + x.len() + y.len());
    point.push(0x04);
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    point
}

impl CryptoProvider for RingProvider {
    fn verify(&self, alg: SignatureAlgorithm, key: &PublicKey, message: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        if !key.supports(alg) || !key.is_well_formed() {
            return Err(CryptoError::InvalidKey);
        }
        let result =
            match (alg, key) {
                (SignatureAlgorithm::Es256, PublicKey::EcP256 { x, y }) => {
                    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, uncompressed_point(x, y))
                        .verify(message, sig)
                }
                (SignatureAlgorithm::Es384, PublicKey::EcP384 { x, y }) => {
                    signature::UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, uncompressed_point(x, y))
                        .verify(message, sig)
                }
                (SignatureAlgorithm::Ed25519, PublicKey::Ed25519(k)) => {
                    signature::UnparsedPublicKey::new(&signature::ED25519, k).verify(message, sig)
                }
                (SignatureAlgorithm::Rs256, PublicKey::Rsa { n, e }) => signature::RsaPublicKeyComponents { n, e }
                    .verify(&signature::RSA_PKCS1_2048_8192_SHA256, message, sig),
                (SignatureAlgorithm::Ps256, PublicKey::Rsa { n, e }) => signature::RsaPublicKeyComponents { n, e }
                    .verify(&signature::RSA_PSS_2048_8192_SHA256, message, sig),
                _ => return Err(CryptoError::InvalidKey),
            };
        result.map_err(|_| CryptoError::InvalidSignature)
    }

    fn digest(&self, alg: HashAlgorithm, data: &[u8]) -> Vec<u8> {
        let algorithm = match alg {
            HashAlgorithm::Sha256 => &digest::SHA256,
            HashAlgorithm::Sha384 => &digest::SHA384,
            HashAlgorithm::Sha512 => &digest::SHA512,
        };
        digest::digest(algorithm, data).as_ref().to_vec()
    }

    fn generate_p256(&self) -> Result<P256KeyPair, CryptoError> {
        let random = ring::rand::SystemRandom::new();
        // A random 32-byte string is a valid scalar except with negligible
        // probability; the loop only guards against that.
        for _ in 0..8 {
            let mut candidate = [0u8; 32];
            random.fill(&mut candidate).map_err(|_| CryptoError::UnsupportedAlgorithm)?;
            if let Ok(secret) = p256::SecretKey::from_slice(&candidate) {
                let point = secret.public_key().to_encoded_point(false);
                let (Some(x), Some(y)) = (point.x(), point.y()) else { continue };
                return Ok(P256KeyPair { private_key: candidate.to_vec(), x: x.to_vec(), y: y.to_vec() });
            }
        }
        Err(CryptoError::UnsupportedAlgorithm)
    }

    fn ecdh_p256(&self, private_key: &[u8], peer_x: &[u8], peer_y: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if peer_x.len() != 32 || peer_y.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }
        let secret = p256::SecretKey::from_slice(private_key).map_err(|_| CryptoError::InvalidKey)?;
        // Rejects points that are not on the curve, and the identity.
        let peer = p256::PublicKey::from_sec1_bytes(&uncompressed_point(peer_x, peer_y))
            .map_err(|_| CryptoError::InvalidKey)?;
        let shared = (peer.to_projective() * *secret.to_nonzero_scalar()).to_affine();
        Ok(shared.x().to_vec())
    }

    fn aes_gcm_open(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let algorithm = match key.len() {
            16 => &aead::AES_128_GCM,
            32 => &aead::AES_256_GCM,
            _ => return Err(CryptoError::UnsupportedAlgorithm),
        };
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(algorithm, key).map_err(|_| CryptoError::InvalidKey)?);
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::InvalidKey)?;
        let mut buffer = Vec::with_capacity(ciphertext.len() + tag.len());
        buffer.extend_from_slice(ciphertext);
        buffer.extend_from_slice(tag);
        let length = key
            .open_in_place(nonce, aead::Aad::from(aad), &mut buffer)
            .map_err(|_| CryptoError::InvalidSignature)?
            .len();
        buffer.truncate(length);
        Ok(buffer)
    }

    fn sign_es256(&self, pkcs8: &[u8], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let random = ring::rand::SystemRandom::new();
        let key = signature::EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &random)
            .map_err(|_| CryptoError::InvalidKey)?;
        key.sign(&random, message).map(|s| s.as_ref().to_vec()).map_err(|_| CryptoError::InvalidKey)
    }
}

/// A fresh, unpredictable token of `bytes` random bytes from the operating
/// system, written as lowercase hexadecimal. For nonces and `state` values.
/// `None` when the random number generator fails.
pub fn random_token(bytes: usize) -> Option<String> {
    let mut buffer = vec![0u8; bytes];
    ring::rand::SystemRandom::new().fill(&mut buffer).ok()?;
    Some(buffer.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn sha2_known_answers() {
        let p = RingProvider;
        assert_eq!(
            p.digest(HashAlgorithm::Sha256, b"abc"),
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(p.digest(HashAlgorithm::Sha384, b"abc").len(), 48);
        assert_eq!(p.digest(HashAlgorithm::Sha512, b"abc").len(), 64);
    }

    /// RFC 8032 section 7.1, TEST 2.
    #[test]
    fn ed25519_rfc8032_vector() {
        let p = RingProvider;
        let key = PublicKey::Ed25519(hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"));
        let sig = hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        assert_eq!(p.verify(SignatureAlgorithm::Ed25519, &key, &hex("72"), &sig), Ok(()));
        assert_eq!(p.verify(SignatureAlgorithm::Ed25519, &key, &hex("73"), &sig), Err(CryptoError::InvalidSignature));
        assert_eq!(p.verify(SignatureAlgorithm::Es256, &key, &hex("72"), &sig), Err(CryptoError::InvalidKey));
    }

    /// RFC 7518 Appendix C: Bob's static key and Alice's ephemeral public key.
    #[test]
    fn ecdh_matches_rfc7518_appendix_c() {
        let b64 = |s: &str| {
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut out = Vec::new();
            let (mut acc, mut bits) = (0u32, 0);
            for c in s.bytes() {
                acc = (acc << 6) | T.iter().position(|&t| t == c).unwrap() as u32;
                bits += 6;
                if bits >= 8 {
                    bits -= 8;
                    out.push((acc >> bits) as u8);
                }
            }
            out
        };
        let d = b64("VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw");
        let x = b64("gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0");
        let y = b64("SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps");
        let z = RingProvider.ecdh_p256(&d, &x, &y).unwrap();
        let expected: [u8; 32] = [
            158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49, 110, 163, 218, 128,
            106, 72, 246, 218, 167, 121, 140, 254, 144, 196,
        ];
        assert_eq!(z, expected);
        // A point that is not on the curve is refused.
        let mut off = y.clone();
        off[31] ^= 1;
        assert_eq!(RingProvider.ecdh_p256(&d, &x, &off), Err(CryptoError::InvalidKey));
    }

    #[test]
    fn generated_keys_agree() {
        let a = RingProvider.generate_p256().unwrap();
        let b = RingProvider.generate_p256().unwrap();
        assert_ne!(a.private_key, b.private_key);
        let ab = RingProvider.ecdh_p256(&a.private_key, &b.x, &b.y).unwrap();
        let ba = RingProvider.ecdh_p256(&b.private_key, &a.x, &a.y).unwrap();
        assert_eq!(ab, ba);
        assert!(!format!("{a:?}").contains(&format!("{:?}", a.private_key)));
    }

    /// NIST GCM test case 4 (AES-128, with additional data).
    #[test]
    fn aes_gcm_opens_a_known_vector() {
        let key = hex("feffe9928665731c6d6a8f9467308308");
        let nonce = hex("cafebabefacedbaddecaf888");
        let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let ciphertext = hex(concat!(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e",
            "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
        ));
        let tag = hex("5bc94fbc3221a5db94fae95ae7121a47");
        let plain = RingProvider.aes_gcm_open(&key, &nonce, &aad, &ciphertext, &tag).unwrap();
        assert_eq!(plain[..4], hex("d9313225")[..]);
        assert_eq!(plain.len(), 60);
        let mut bad = tag.clone();
        bad[0] ^= 1;
        assert_eq!(
            RingProvider.aes_gcm_open(&key, &nonce, &aad, &ciphertext, &bad),
            Err(CryptoError::InvalidSignature)
        );
        assert!(RingProvider.aes_gcm_open(&key[..8], &nonce, &aad, &ciphertext, &tag).is_err());
    }
}
