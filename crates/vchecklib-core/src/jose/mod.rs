//! JOSE processing implemented by vchecklib: JWS Compact Serialization
//! (RFC 7515), JWK public keys (RFC 7517/7518/8037) and the JWT claims used
//! by credential formats (RFC 7519). Cryptographic primitives are delegated
//! to the `CryptoProvider`.

pub(crate) mod jwk;
pub(crate) mod jws;
