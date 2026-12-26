//! Verification-key handling for `inspect`.
//!
//! Keys come from exactly three places, none of which involves the network:
//! keys the caller supplied, a certificate embedded in the credential, and
//! identifiers that encode their own key (`did:key`, `did:jwk`). Header
//! parameters that point elsewhere (`jku`, `x5u`, an embedded `jwk`) are never
//! followed or trusted.

use crate::crypto::{CryptoError, CryptoProvider, PublicKey, SignatureAlgorithm};
use crate::did::{self, DidKeyError, DidMethod};
use crate::inspect::Ctx;
use crate::jose::jwk::{self, JwkError};
use crate::json;
use crate::limits::Limits;
use crate::report::{CertificateInfo, KeySource, ReasonCode};
use serde_json::{Map, Value};

/// A verification key the caller already knows, for example from a locally
/// configured issuer registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownKey {
    pub(crate) kid: Option<String>,
    pub(crate) key: PublicKey,
    pub(crate) alg: Option<SignatureAlgorithm>,
    pub(crate) issuer: Option<String>,
}

/// Why a caller-supplied key was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownKeyError {
    /// Not a valid public JWK / JWK Set (or it contains private key material).
    Malformed,
    /// A valid JWK of a key type or curve this build does not verify with.
    Unsupported,
}

impl std::fmt::Display for KnownKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KnownKeyError::Malformed => "not a valid public JWK",
            KnownKeyError::Unsupported => "unsupported JWK key type or curve",
        })
    }
}

impl std::error::Error for KnownKeyError {}

impl From<JwkError> for KnownKeyError {
    fn from(e: JwkError) -> Self {
        match e {
            JwkError::Malformed => KnownKeyError::Malformed,
            JwkError::Unsupported => KnownKeyError::Unsupported,
        }
    }
}

const KEY_JSON_DEPTH: usize = 8;

impl KnownKey {
    /// Build from a backend-neutral public key and an optional key id.
    pub fn new(kid: Option<String>, key: PublicKey) -> Result<Self, KnownKeyError> {
        if !key.is_well_formed() {
            return Err(KnownKeyError::Malformed);
        }
        Ok(KnownKey { kid, key, alg: None, issuer: None })
    }

    /// Parse a single public JWK.
    pub fn from_jwk_json(text: &str) -> Result<Self, KnownKeyError> {
        let value = json::parse(text.as_bytes(), KEY_JSON_DEPTH).map_err(|_| KnownKeyError::Malformed)?;
        Self::from_jwk_value(&value)
    }

    /// Parse a JWK or a JWK Set (`{"keys":[...]}`). Keys of unsupported types
    /// inside a set are skipped; malformed keys are an error.
    pub fn from_jwk_or_set_json(text: &str) -> Result<Vec<Self>, KnownKeyError> {
        let value = json::parse(text.as_bytes(), KEY_JSON_DEPTH).map_err(|_| KnownKeyError::Malformed)?;
        match value.get("keys") {
            Some(Value::Array(keys)) => {
                let mut out = Vec::new();
                for key in keys {
                    match Self::from_jwk_value(key) {
                        Ok(k) => out.push(k),
                        Err(KnownKeyError::Unsupported) => {}
                        Err(e) => return Err(e),
                    }
                }
                Ok(out)
            }
            Some(_) => Err(KnownKeyError::Malformed),
            None => Ok(vec![Self::from_jwk_value(&value)?]),
        }
    }

    fn from_jwk_value(value: &Value) -> Result<Self, KnownKeyError> {
        let parsed = jwk::parse_public_jwk(value)?;
        Ok(KnownKey { kid: parsed.kid, key: parsed.key, alg: parsed.alg, issuer: None })
    }

    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// Restrict the key to credentials whose stated issuer (or, for a
    /// presentation, holder) is exactly `issuer`.
    ///
    /// An unrestricted key is tried for every credential, so with keys of
    /// several issuers in one verifier a credential naming issuer A would
    /// verify under the key of issuer B. Scope each key, or use one verifier
    /// per issuer. Formats without an issuer identifier (mdoc) never match a
    /// restricted key.
    pub fn for_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// The issuer this key is restricted to, if any.
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }
}

/// A candidate key together with where it came from.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedKey {
    pub key: PublicKey,
    pub alg: Option<SignatureAlgorithm>,
    pub source: KeySource,
    /// Whether the key is tied to the issuer the credential names: supplied by
    /// the caller, taken from the signer certificate, or derived from a DID
    /// equal to the stated issuer.
    pub bound_to_issuer: bool,
    pub certificate: Option<CertificateInfo>,
    /// Position of the caller-supplied key, or of the trust anchor the
    /// certificate chains to, in the options it came from.
    pub origin: Option<usize>,
    /// Authority key identifiers of the certificates on the path that was
    /// validated up to a trust anchor. Empty for every other kind of key.
    pub authority_key_ids: Vec<Vec<u8>>,
}

/// A key source that was present but unusable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyProblem {
    pub code: ReasonCode,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Candidates {
    pub keys: Vec<ResolvedKey>,
    pub problems: Vec<KeyProblem>,
}

/// Caller-supplied keys applicable to a credential that names `kid` and is
/// attributed to `issuer`. Keys restricted to another issuer never apply.
/// Among the rest, an exact `kid` match wins; otherwise keys without a `kid`
/// apply, and a credential without a `kid` may be checked against all of them.
pub(crate) fn known(known: &[KnownKey], kid: Option<&str>, issuer: Option<&str>) -> Vec<ResolvedKey> {
    let known: Vec<(usize, &KnownKey)> = known
        .iter()
        .enumerate()
        .filter(|(_, k)| k.issuer.as_deref().is_none_or(|scoped| Some(scoped) == issuer))
        .collect();
    let to_resolved = |(index, k): &(usize, &KnownKey)| ResolvedKey {
        key: k.key.clone(),
        alg: k.alg,
        source: KeySource::CallerSupplied,
        bound_to_issuer: true,
        certificate: None,
        origin: Some(*index),
        authority_key_ids: Vec::new(),
    };
    match kid {
        Some(kid) => {
            let exact: Vec<ResolvedKey> =
                known.iter().filter(|(_, k)| k.kid.as_deref() == Some(kid)).map(to_resolved).collect();
            if exact.is_empty() {
                known.iter().filter(|(_, k)| k.kid.is_none()).map(to_resolved).collect()
            } else {
                exact
            }
        }
        None => known.iter().map(to_resolved).collect(),
    }
}

/// Derive a key from a `did:key` / `did:jwk` DID URL. Returns nothing for
/// other identifiers.
pub(crate) fn from_did_url(url: &str, issuer: Option<&str>, limits: &Limits, out: &mut Candidates) {
    let did = did::did_of(url);
    match did::resolve_offline(did, limits.max_depth.min(KEY_JSON_DEPTH)) {
        Ok((key, alg, method)) => out.keys.push(ResolvedKey {
            key,
            alg,
            source: match method {
                DidMethod::Key => KeySource::DidKey,
                DidMethod::Jwk => KeySource::DidJwk,
            },
            bound_to_issuer: issuer.is_none_or(|i| did::did_of(i) == did),
            certificate: None,
            origin: None,
            authority_key_ids: Vec::new(),
        }),
        Err(DidKeyError::NotApplicable) => {}
        Err(e) => out
            .problems
            .push(KeyProblem { code: e.code(), detail: "the DID encodes a key that cannot be used".to_string() }),
    }
}

impl KeyProblem {
    /// Whether the problem is a defect of the credential, as opposed to
    /// something this build cannot process.
    pub(crate) fn is_definite(&self) -> bool {
        !matches!(self.code, ReasonCode::KeyTypeUnsupported | ReasonCode::CertificateChainUnsupported)
    }
}

impl Candidates {
    /// A certificate chain that leads to a trust anchor but breaks a path rule.
    pub(crate) fn chain_failure(&self) -> Option<&KeyProblem> {
        self.problems.iter().find(|p| {
            matches!(
                p.code,
                ReasonCode::CertificateChainInvalid
                    | ReasonCode::CertificateExpired
                    | ReasonCode::CertificateNotYetValid
            )
        })
    }
}

/// Key of the leaf certificate of an embedded chain (`x5c` / `x5chain`, leaf
/// first). With trust anchors configured the chain is validated: a chain
/// that reaches an anchor yields a [`KeySource::TrustedCertificate`] key, a
/// chain that breaks a rule yields no key at all.
#[cfg(feature = "x509")]
pub(crate) fn from_chain<T: AsRef<[u8]>>(chain: &[T], ctx: &Ctx<'_>, out: &mut Candidates) {
    use crate::x509::{self, ChainOutcome};
    let Some(leaf_der) = chain.first() else { return };
    let mut problem = |code, detail: &str| out.problems.push(KeyProblem { code, detail: detail.to_string() });
    let leaf = match x509::parse(leaf_der.as_ref()) {
        Ok(leaf) => leaf,
        Err(fail) => return problem(fail.code, &fail.detail),
    };
    let anchors = &ctx.options.trust_anchors;
    let mut trusted = None;
    let mut authority_key_ids = Vec::new();
    if !anchors.is_empty() {
        let mut parsed = vec![leaf.clone()];
        for der in &chain[1..] {
            match x509::parse(der.as_ref()) {
                Ok(cert) => parsed.push(cert),
                Err(fail) => return problem(fail.code, &fail.detail),
            }
        }
        let skew = i64::from(ctx.options.clock_skew_secs);
        match x509::validate_chain(&parsed, anchors, ctx.options.now, skew, ctx.crypto) {
            ChainOutcome::Trusted(anchor, path_len) => {
                trusted = Some(anchor);
                authority_key_ids = parsed[..path_len].iter().filter_map(|c| c.authority_key_id.clone()).collect();
            }
            ChainOutcome::NotAnchored => {}
            ChainOutcome::Invalid(code, detail) => return problem(code, detail),
            ChainOutcome::Unsupported(detail) => return problem(ReasonCode::CertificateChainUnsupported, detail),
        }
    }
    match leaf.key {
        Ok(key) => out.keys.push(ResolvedKey {
            key,
            alg: None,
            source: if trusted.is_some() { KeySource::TrustedCertificate } else { KeySource::EmbeddedCertificate },
            bound_to_issuer: true,
            certificate: Some(CertificateInfo { chain_validated: trusted.is_some(), ..leaf.info }),
            origin: trusted,
            authority_key_ids,
        }),
        Err(code) => problem(code, "the embedded certificate carries a key that cannot be used"),
    }
}

/// Collect candidate keys for a JWS: known keys, `x5c` leaf, DID in `kid` or
/// in the issuer identifier.
pub(crate) fn for_jws(header: &Map<String, Value>, issuer: Option<&str>, ctx: &Ctx<'_>) -> Candidates {
    let limits = &ctx.options.limits;
    let kid = header.get("kid").and_then(Value::as_str);
    let mut out = Candidates { keys: known(&ctx.options.known_keys, kid, issuer), problems: Vec::new() };

    #[cfg(feature = "x509")]
    if let Some(x5c) = header.get("x5c") {
        let entries = x5c.as_array().filter(|a| !a.is_empty() && a.len() <= limits.max_certificates);
        let chain: Option<Vec<Vec<u8>>> =
            entries.and_then(|a| a.iter().map(|entry| crate::b64::std_decode(entry.as_str()?).ok()).collect());
        match chain {
            Some(chain) => from_chain(&chain, ctx, &mut out),
            None => out.problems.push(KeyProblem {
                code: ReasonCode::MalformedCertificate,
                detail: "x5c is not a non-empty array of base64 certificates within the chain limit".to_string(),
            }),
        }
    }

    let did_url = match (kid, issuer) {
        (Some(kid), _) if kid.starts_with("did:") => Some(kid),
        (_, Some(iss)) if iss.starts_with("did:") => Some(iss),
        _ => None,
    };
    if let Some(url) = did_url {
        from_did_url(url, issuer, limits, &mut out);
    }
    out
}

#[derive(Debug)]
pub(crate) enum Outcome {
    Valid(ResolvedKey),
    /// At least one usable key was tried and none verified the signature.
    Invalid,
    /// Keys were available but none is of a type usable with the algorithm.
    KeyMismatch,
    /// The crypto backend does not implement the algorithm.
    AlgorithmUnsupported,
    /// No key at all.
    NoKey,
}

/// Verify `signature` against every compatible candidate.
pub(crate) fn verify_any(
    crypto: &dyn CryptoProvider,
    alg: SignatureAlgorithm,
    candidates: &[ResolvedKey],
    message: &[u8],
    signature: &[u8],
) -> Outcome {
    if candidates.is_empty() {
        return Outcome::NoKey;
    }
    let mut tried = false;
    for candidate in candidates {
        if !candidate.key.supports(alg) || !candidate.key.is_well_formed() {
            continue;
        }
        if candidate.alg.is_some_and(|restricted| restricted != alg) {
            continue;
        }
        tried = true;
        match crypto.verify(alg, &candidate.key, message, signature) {
            Ok(()) => return Outcome::Valid(candidate.clone()),
            Err(CryptoError::UnsupportedAlgorithm) => return Outcome::AlgorithmUnsupported,
            Err(CryptoError::InvalidSignature | CryptoError::InvalidKey) => {}
        }
    }
    if tried {
        Outcome::Invalid
    } else {
        Outcome::KeyMismatch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str = r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;

    #[test]
    fn known_key_selection() {
        let with_kid = |kid: &str| {
            let mut k = KnownKey::from_jwk_json(ED).unwrap();
            k.kid = Some(kid.to_string());
            k
        };
        let keys = vec![with_kid("a"), with_kid("b"), KnownKey::from_jwk_json(ED).unwrap()];
        assert_eq!(known(&keys, Some("a"), None).len(), 1);
        assert_eq!(known(&keys, Some("zzz"), None).len(), 1, "falls back to kid-less keys");
        assert_eq!(known(&keys, None, None).len(), 3);

        let scoped = vec![with_kid("a").for_issuer("https://a.example"), with_kid("a")];
        assert_eq!(known(&scoped, Some("a"), Some("https://a.example")).len(), 2);
        assert_eq!(known(&scoped, Some("a"), Some("https://b.example")).len(), 1, "scoped key is not offered");
        assert_eq!(known(&scoped, Some("a"), None).len(), 1, "no issuer never matches a scoped key");
        assert_eq!(known(&keys[..2], Some("zzz"), None).len(), 0);
    }

    #[test]
    fn jwk_set_parsing() {
        let set = format!(r#"{{"keys":[{ED},{{"kty":"EC","crv":"secp256k1","x":"AA","y":"AA"}}]}}"#);
        assert_eq!(KnownKey::from_jwk_or_set_json(&set).unwrap().len(), 1);
        assert_eq!(KnownKey::from_jwk_or_set_json(ED).unwrap().len(), 1);
        assert_eq!(KnownKey::from_jwk_or_set_json(r#"{"keys":[{"kty":"OKP"}]}"#), Err(KnownKeyError::Malformed));
        assert_eq!(KnownKey::from_jwk_json("nope"), Err(KnownKeyError::Malformed));
    }

    #[test]
    fn did_binding() {
        let did = "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2";
        let url = format!("{did}#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2");
        let limits = Limits::default();
        let mut c = Candidates::default();
        from_did_url(&url, Some(did), &limits, &mut c);
        assert!(c.keys[0].bound_to_issuer);
        let mut c = Candidates::default();
        from_did_url(&url, Some("https://issuer.example"), &limits, &mut c);
        assert!(!c.keys[0].bound_to_issuer);
        let mut c = Candidates::default();
        from_did_url("https://issuer.example/keys/1", None, &limits, &mut c);
        assert!(c.keys.is_empty() && c.problems.is_empty());
    }
}
