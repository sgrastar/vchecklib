//! The trust store: which issuers a verifier trusts, for which kinds of
//! credential, and how their claims map to profile attributes.
//!
//! A trust pack is declarative data. A signed pack is a compact JWS whose
//! signing key the caller trusts through a channel of its own; nothing inside
//! a pack can make the pack trusted.

use crate::b64;
use crate::crypto::{CryptoProvider, HashAlgorithm, PublicKey};
use crate::jose::jws::{self, Algorithm};
use crate::json;
use crate::keys::{self, KnownKey, Outcome};
use crate::limits::Limits;
use crate::time;
use serde_json::{Map, Value};

/// `typ` of a signed trust pack.
pub const TRUST_PACK_TYP: &str = "vchecklib-trust-pack+jwt";
/// Schema version of the trust pack payload this build reads.
pub const TRUST_PACK_SCHEMA_VERSION: u64 = 1;

const PACK_JSON_DEPTH: usize = 16;

/// Why a trust pack was not loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustPackError {
    /// Not a compact JWS of type `vchecklib-trust-pack+jwt`, or not JSON.
    Malformed(String),
    /// None of the supplied pack keys verifies the signature.
    SignatureInvalid,
    /// The signature algorithm is not available.
    UnsupportedAlgorithm,
    /// The payload uses a schema version this build does not read.
    UnsupportedSchema(u64),
    /// The pack is older than the version the caller has already seen.
    Rollback { version: u64, minimum: u64 },
    /// A member is missing or has the wrong form.
    Invalid(String),
}

impl std::fmt::Display for TrustPackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TrustPackError::Malformed(detail) => write!(f, "not a trust pack: {detail}"),
            TrustPackError::SignatureInvalid => f.write_str("the trust pack is not signed by a trusted pack key"),
            TrustPackError::UnsupportedAlgorithm => f.write_str("the trust pack signature algorithm is not supported"),
            TrustPackError::UnsupportedSchema(version) => write!(f, "unsupported trust pack schema version {version}"),
            TrustPackError::Rollback { version, minimum } => {
                write!(f, "trust pack version {version} is older than the minimum accepted version {minimum}")
            }
            TrustPackError::Invalid(detail) => write!(f, "invalid trust pack: {detail}"),
        }
    }
}

impl std::error::Error for TrustPackError {}

/// Identity of a loaded trust pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPackInfo {
    pub pack_id: String,
    /// Monotonic version. Persist it and pass it back as the minimum version
    /// on the next load to refuse older packs.
    pub version: u64,
    pub issued_at: i64,
    pub expires_at: Option<i64>,
    pub source: Option<String>,
    /// RFC 7638 SHA-256 thumbprint of the key that verified the pack.
    /// `None` for a pack loaded without a signature.
    pub signer_fingerprint: Option<String>,
}

/// What an issuer is trusted to issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CredentialRule {
    pub format: String,
    /// `vct`, `docType` or a W3C `type` value.
    pub credential_type: String,
    pub profile: Option<String>,
    pub status_required: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TrustedIssuer {
    /// Identifier of the registration, unique within its pack.
    pub id: String,
    /// The identifier credentials name as their issuer (`iss`, `issuer`).
    pub credential_issuer: Option<String>,
    pub display_name: String,
    pub keys: Vec<KnownKey>,
    #[cfg(feature = "x509")]
    pub certificates: Vec<crate::x509::TrustAnchor>,
    pub credentials: Vec<CredentialRule>,
}

/// How one profile attribute is read from a credential.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct AttributeRule {
    pub id: String,
    /// Identifier of the claim, as reports list it.
    pub claim: String,
    /// Values that satisfy the attribute; `None` when any value does.
    pub accepted: Option<Vec<Value>>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Profile {
    pub id: String,
    pub attributes: Vec<AttributeRule>,
}

impl Profile {
    pub fn attribute(&self, id: &str) -> Option<&AttributeRule> {
        self.attributes.iter().find(|a| a.id == id)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Pack {
    pub info: TrustPackInfo,
    pub issuers: Vec<TrustedIssuer>,
    pub profiles: Vec<Profile>,
}

impl Pack {
    /// Whether the pack may be relied on at `now`.
    pub fn usable_at(&self, now: i64, skew: i64) -> bool {
        self.info.issued_at <= now.saturating_add(skew)
            && self.info.expires_at.is_none_or(|end| end >= now.saturating_sub(skew))
    }
}

/// Trusted issuers and profiles, from one or more trust packs.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TrustStore {
    pub(crate) packs: Vec<Pack>,
}

impl TrustStore {
    /// A store that trusts nobody.
    pub fn new() -> Self {
        TrustStore::default()
    }

    /// Load a signed trust pack.
    ///
    /// `pack_keys` are the keys you accept as pack signers, obtained through
    /// a channel you trust. `minimum_version` refuses a pack older than one
    /// you have already used (rollback protection): pass the `version` of the
    /// last pack you loaded for this `packId`.
    pub fn from_signed_pack(
        pack: &[u8],
        pack_keys: &[KnownKey],
        minimum_version: Option<u64>,
        crypto: &dyn CryptoProvider,
    ) -> Result<Self, TrustPackError> {
        let malformed = |detail: &str| TrustPackError::Malformed(detail.to_string());
        let text = std::str::from_utf8(pack).map_err(|_| malformed("not UTF-8 text"))?.trim();
        let limits = Limits { max_depth: PACK_JSON_DEPTH, ..Limits::default() };
        if text.len() > limits.max_input_bytes {
            return Err(malformed("larger than the input limit"));
        }
        let jws = jws::parse_compact(text, &limits).map_err(|fail| TrustPackError::Malformed(fail.detail))?;
        if jws.typ().as_deref() != Some(TRUST_PACK_TYP) {
            return Err(malformed("the JWS type is not vchecklib-trust-pack+jwt"));
        }
        let Algorithm::Supported(alg) = jws.algorithm else {
            return Err(TrustPackError::UnsupportedAlgorithm);
        };
        let candidates = keys::known(pack_keys, jws.kid(), None);
        let key = match keys::verify_any(crypto, alg, &candidates, jws.signing_input, &jws.signature) {
            Outcome::Valid(key) => key,
            Outcome::AlgorithmUnsupported => return Err(TrustPackError::UnsupportedAlgorithm),
            _ => return Err(TrustPackError::SignatureInvalid),
        };
        let payload = jws.payload_object(&limits).map_err(|fail| TrustPackError::Malformed(fail.detail))?;
        let mut pack = parse_pack(&payload, true)?;
        pack.info.signer_fingerprint = Some(jwk_thumbprint(&key.key, crypto));
        if let Some(minimum) = minimum_version.filter(|minimum| pack.info.version < *minimum) {
            return Err(TrustPackError::Rollback { version: pack.info.version, minimum });
        }
        Ok(TrustStore { packs: vec![pack] })
    }

    /// Load trust data that carries no signature: issuers an administrator
    /// registered by hand, after checking their keys through a channel of
    /// their own. Same JSON as the payload of a signed pack; `expiresAt` is
    /// optional.
    pub fn from_local_json(text: &str) -> Result<Self, TrustPackError> {
        let payload = json::parse_object(text.as_bytes(), PACK_JSON_DEPTH)
            .map_err(|fail| TrustPackError::Malformed(fail.detail))?;
        Ok(TrustStore { packs: vec![parse_pack(&payload, false)?] })
    }

    /// Add the packs of another store. A pack replaces one with the same
    /// `packId` only if its version is not lower.
    pub fn merge(&mut self, other: TrustStore) {
        for pack in other.packs {
            match self.packs.iter_mut().find(|p| p.info.pack_id == pack.info.pack_id) {
                Some(existing) if pack.info.version >= existing.info.version => *existing = pack,
                Some(_) => {}
                None => self.packs.push(pack),
            }
        }
    }

    /// The packs in this store.
    pub fn packs(&self) -> Vec<&TrustPackInfo> {
        self.packs.iter().map(|p| &p.info).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.packs.iter().all(|p| p.issuers.is_empty())
    }
}

/// RFC 7638 JWK thumbprint with SHA-256, base64url.
pub(crate) fn jwk_thumbprint(key: &PublicKey, crypto: &dyn CryptoProvider) -> String {
    let e = b64::url_encode;
    // Members in lexicographic order, no whitespace.
    let canonical = match key {
        PublicKey::EcP256 { x, y } => format!(r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#, e(x), e(y)),
        PublicKey::EcP384 { x, y } => format!(r#"{{"crv":"P-384","kty":"EC","x":"{}","y":"{}"}}"#, e(x), e(y)),
        PublicKey::Ed25519(x) => format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, e(x)),
        PublicKey::Rsa { n, e: exponent } => format!(r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#, e(exponent), e(n)),
    };
    e(&crypto.digest(HashAlgorithm::Sha256, canonical.as_bytes()))
}

fn invalid(detail: impl Into<String>) -> TrustPackError {
    TrustPackError::Invalid(detail.into())
}

fn text<'a>(object: &'a Map<String, Value>, name: &str, context: &str) -> Result<&'a str, TrustPackError> {
    object
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid(format!("{context}: \"{name}\" must be a non-empty string")))
}

fn optional_text(object: &Map<String, Value>, name: &str, context: &str) -> Result<Option<String>, TrustPackError> {
    match object.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if !value.is_empty() => Ok(Some(value.clone())),
        Some(_) => Err(invalid(format!("{context}: \"{name}\" must be a non-empty string"))),
    }
}

fn objects<'a>(
    object: &'a Map<String, Value>,
    name: &str,
    context: &str,
) -> Result<Vec<&'a Map<String, Value>>, TrustPackError> {
    match object.get(name) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_object().ok_or_else(|| invalid(format!("{context}: \"{name}\" must hold objects"))))
            .collect(),
        Some(_) => Err(invalid(format!("{context}: \"{name}\" must be an array"))),
    }
}

fn timestamp(object: &Map<String, Value>, name: &str) -> Result<Option<i64>, TrustPackError> {
    match optional_text(object, name, "pack")? {
        None => Ok(None),
        Some(value) => time::parse_rfc3339(&value)
            .map(Some)
            .ok_or_else(|| invalid(format!("pack: \"{name}\" must be an RFC 3339 time"))),
    }
}

fn parse_pack(payload: &Map<String, Value>, signed: bool) -> Result<Pack, TrustPackError> {
    let schema = payload.get("schemaVersion").and_then(Value::as_u64).ok_or_else(|| invalid("pack: schemaVersion"))?;
    if schema != TRUST_PACK_SCHEMA_VERSION {
        return Err(TrustPackError::UnsupportedSchema(schema));
    }
    let info = TrustPackInfo {
        pack_id: text(payload, "packId", "pack")?.to_string(),
        version: payload
            .get("version")
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid("pack: \"version\" must be a non-negative integer"))?,
        issued_at: timestamp(payload, "issuedAt")?.ok_or_else(|| invalid("pack: \"issuedAt\" is required"))?,
        expires_at: timestamp(payload, "expiresAt")?,
        source: optional_text(payload, "source", "pack")?,
        signer_fingerprint: None,
    };
    if signed && info.expires_at.is_none() {
        return Err(invalid("pack: a signed pack must state \"expiresAt\""));
    }

    let mut profiles = Vec::new();
    for profile in objects(payload, "profiles", "pack")? {
        let id = text(profile, "id", "profile")?.to_string();
        let context = format!("profile {id}");
        let mut attributes = Vec::new();
        let rules = profile
            .get("attributes")
            .and_then(Value::as_object)
            .ok_or_else(|| invalid(format!("{context}: \"attributes\" must be an object of attribute name to rule")))?;
        for (name, rule) in rules {
            let rule =
                rule.as_object().ok_or_else(|| invalid(format!("{context}: attribute {name} must be an object")))?;
            let accepted = match (rule.get("equals"), rule.get("oneOf")) {
                (Some(_), Some(_)) => {
                    return Err(invalid(format!("{context}: attribute {name} has both equals and oneOf")))
                }
                (Some(value), None) => Some(vec![value.clone()]),
                (None, Some(Value::Array(values))) if !values.is_empty() => Some(values.clone()),
                (None, Some(_)) => {
                    return Err(invalid(format!("{context}: oneOf of {name} must be a non-empty array")))
                }
                (None, None) => None,
            };
            attributes.push(AttributeRule {
                id: name.clone(),
                claim: text(rule, "claim", &format!("{context}, attribute {name}"))?.to_string(),
                accepted,
            });
        }
        if profiles.iter().any(|p: &Profile| p.id == id) {
            return Err(invalid(format!("profile {id} is defined twice")));
        }
        profiles.push(Profile { id, attributes });
    }

    let mut issuers: Vec<TrustedIssuer> = Vec::new();
    for issuer in objects(payload, "issuers", "pack")? {
        let id = text(issuer, "id", "issuer")?.to_string();
        let context = format!("issuer {id}");
        if issuers.iter().any(|i| i.id == id) {
            return Err(invalid(format!("{context} is registered twice")));
        }
        let credential_issuer = optional_text(issuer, "credentialIssuer", &context)?;

        let mut issuer_keys = Vec::new();
        for jwk in issuer.get("keys").and_then(Value::as_array).into_iter().flatten() {
            let key = KnownKey::from_jwk_json(&jwk.to_string())
                .map_err(|e| invalid(format!("{context}: a key is not usable ({e})")))?;
            // A key is only ever offered to credentials that name this issuer.
            let scope = credential_issuer
                .clone()
                .ok_or_else(|| invalid(format!("{context}: keys need \"credentialIssuer\" to be tied to")))?;
            issuer_keys.push(key.for_issuer(scope));
        }
        if issuer.get("keys").is_some_and(|keys| !keys.is_array()) {
            return Err(invalid(format!("{context}: \"keys\" must be an array of JWKs")));
        }

        let certificates = match issuer.get("certificates") {
            None => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| item.as_str().and_then(|encoded| b64::std_decode(encoded).ok()))
                .collect::<Option<Vec<Vec<u8>>>>()
                .ok_or_else(|| invalid(format!("{context}: \"certificates\" must hold base64 DER certificates")))?,
            Some(_) => return Err(invalid(format!("{context}: \"certificates\" must be an array"))),
        };
        #[cfg(not(feature = "x509"))]
        if !certificates.is_empty() {
            return Err(invalid(format!("{context}: certificates need the x509 feature")));
        }
        #[cfg(feature = "x509")]
        let certificates = certificates
            .iter()
            .map(|der| crate::x509::TrustAnchor::from_der(der))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| invalid(format!("{context}: a certificate is not usable ({e})")))?;

        let mut credentials = Vec::new();
        for rule in objects(issuer, "credentials", &context)? {
            let profile = optional_text(rule, "profile", &context)?;
            if let Some(profile) = &profile {
                if !profiles.iter().any(|p| &p.id == profile) {
                    return Err(invalid(format!("{context}: profile {profile} is not defined in the pack")));
                }
            }
            let status_required = match rule.get("status").map(Value::as_str) {
                None | Some(Some("optional")) => false,
                Some(Some("required")) => true,
                Some(_) => return Err(invalid(format!("{context}: \"status\" must be \"required\" or \"optional\""))),
            };
            credentials.push(CredentialRule {
                format: text(rule, "format", &context)?.to_string(),
                credential_type: text(rule, "type", &context)?.to_string(),
                profile,
                status_required,
            });
        }
        if credentials.is_empty() {
            return Err(invalid(format!("{context}: at least one entry in \"credentials\" is required")));
        }
        let is_did =
            credential_issuer.as_deref().is_some_and(|id| id.starts_with("did:key:") || id.starts_with("did:jwk:"));
        if issuer_keys.is_empty() && certificates.is_empty() && !is_did {
            return Err(invalid(format!(
                "{context}: needs keys, certificates, or a did:key / did:jwk credentialIssuer"
            )));
        }
        issuers.push(TrustedIssuer {
            id,
            credential_issuer,
            display_name: text(issuer, "displayName", &context)?.to_string(),
            keys: issuer_keys,
            #[cfg(feature = "x509")]
            certificates,
            credentials,
        });
    }
    Ok(Pack { info, issuers, profiles })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;

    fn pack(issuer: &str) -> String {
        format!(
            r#"{{"schemaVersion":1,"packId":"test","version":3,"issuedAt":"2026-01-01T00:00:00Z",
                "profiles":[{{"id":"p","attributes":{{"studentEligibility":{{"claim":"student","equals":true}}}}}}],
                "issuers":[{issuer}]}}"#
        )
    }

    #[test]
    fn local_pack() {
        let issuer = format!(
            r#"{{"id":"u","credentialIssuer":"https://issuer.example","displayName":"U","keys":[{KEY}],
                "credentials":[{{"format":"dc+sd-jwt","type":"t","profile":"p","status":"required"}}]}}"#
        );
        let store = TrustStore::from_local_json(&pack(&issuer)).unwrap();
        let loaded = &store.packs[0];
        assert_eq!(loaded.info.version, 3);
        assert_eq!(loaded.issuers[0].keys[0].issuer(), Some("https://issuer.example"));
        assert!(loaded.issuers[0].credentials[0].status_required);
        assert_eq!(loaded.profiles[0].attribute("studentEligibility").unwrap().accepted, Some(vec![Value::Bool(true)]));
        assert!(loaded.usable_at(1_800_000_000, 60));
        assert!(!loaded.usable_at(1_700_000_000, 60), "before issuedAt");
        assert!(!store.is_empty());
    }

    #[test]
    fn rejected_packs() {
        let rule = r#""credentials":[{"format":"dc+sd-jwt","type":"t"}]"#;
        let cases = [
            // keys without an issuer to tie them to
            format!(r#"{{"id":"u","displayName":"U","keys":[{KEY}],{rule}}}"#),
            // nothing to verify with
            format!(r#"{{"id":"u","credentialIssuer":"https://issuer.example","displayName":"U",{rule}}}"#),
            // no credential rule
            r#"{"id":"u","credentialIssuer":"did:key:z6Mk","displayName":"U"}"#.to_string(),
            // unknown profile
            r#"{"id":"u","credentialIssuer":"did:key:z6Mk","displayName":"U","credentials":[{"format":"f","type":"t","profile":"nope"}]}"#.to_string(),
            // private key material
            format!(r#"{{"id":"u","credentialIssuer":"https://issuer.example","displayName":"U","keys":[{{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"AA"}}],{rule}}}"#),
        ];
        for case in cases {
            assert!(matches!(TrustStore::from_local_json(&pack(&case)), Err(TrustPackError::Invalid(_))), "{case}");
        }
        let did = r#"{"id":"u","credentialIssuer":"did:key:z6Mk","displayName":"U","credentials":[{"format":"ldp_vc","type":"t"}]}"#;
        assert!(TrustStore::from_local_json(&pack(did)).is_ok());
        assert!(TrustStore::from_local_json(&pack(&format!("{did},{did}"))).is_err(), "duplicate id");
        assert_eq!(TrustStore::from_local_json(r#"{"schemaVersion":2}"#), Err(TrustPackError::UnsupportedSchema(2)));
        assert!(matches!(TrustStore::from_local_json("[]"), Err(TrustPackError::Malformed(_))));
    }

    #[test]
    fn merge_keeps_the_newer_pack() {
        let did = r#"{"id":"u","credentialIssuer":"did:key:z6Mk","displayName":"U","credentials":[{"format":"ldp_vc","type":"t"}]}"#;
        let v3 = TrustStore::from_local_json(&pack(did)).unwrap();
        let v2 = TrustStore::from_local_json(&pack(did).replace(r#""version":3"#, r#""version":2"#)).unwrap();
        let mut store = v3.clone();
        store.merge(v2.clone());
        assert_eq!(store.packs()[0].version, 3);
        let mut store = v2;
        store.merge(v3);
        assert_eq!(store.packs()[0].version, 3);
        assert_eq!(store.packs().len(), 1);
    }
}
