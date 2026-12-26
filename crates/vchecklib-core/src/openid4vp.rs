//! OpenID for Verifiable Presentations 1.0, the verifier side.
//!
//! Two steps, both without I/O:
//!
//! 1. [`Transaction::new`] fixes what one request asks for — the client
//!    identifier, the response URI, a nonce, a DCQL query — and writes the
//!    authorization request. The host shows it (a QR code, a link) and keeps
//!    the transaction.
//! 2. [`verify_response`] takes what the wallet posted to the response URI
//!    and decides whether it answers that transaction: every presentation
//!    must be bound to the transaction's nonce and client identifier, match
//!    the query, and be accepted by the policy.
//!
//! A transaction answers one response. The host stores it between the two
//! steps and stores it again afterwards, so that a response sent twice is
//! rejected the second time.
//!
//! Implemented: the response modes `direct_post` and `direct_post.jwt`
//! (encrypted to a key made for the request and stored in the transaction),
//! signed request objects, and the formats `dc+sd-jwt` and `mso_mdoc`. The
//! keys are in `openid4vp_keys`.

use serde_json::{json, Map, Value};

use crate::b64;
use crate::crypto::{CryptoProvider, HashAlgorithm};
use crate::dcql::{
    format_supported, ClaimQuery, CredentialQuery, CredentialSet, DcqlError, DcqlQuery, PathElement, TrustedAuthority,
    AUTHORITY_AKI, FORMAT_MDOC, FORMAT_SD_JWT,
};
use crate::inspect::{CredentialInput, FormatHint};
use crate::json;
use crate::openid4vp_keys::{self, EncryptionKey, RequestSigner, ENC_VALUES};
use crate::presentation::PresentationContext;
use crate::report::{CheckState, ReasonCode, Report, Verdict, REPORT_SCHEMA_VERSION};
use crate::time;
use crate::trust::TrustStore;
use crate::verify::{self, Policy, VerifyOptions, POLICY_VERSION};

/// Why a request could not be created or a stored transaction not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestError(pub(crate) String);

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RequestError {}

impl RequestError {
    pub fn new(message: impl Into<String>) -> Self {
        RequestError(message.into())
    }
}

impl From<DcqlError> for RequestError {
    fn from(error: DcqlError) -> Self {
        RequestError(format!("invalid DCQL query: {error}"))
    }
}

fn request_error<T>(message: impl Into<String>) -> Result<T, RequestError> {
    Err(RequestError(message.into()))
}

/// What the verifier chooses for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestOptions {
    /// The Client Identifier, with its prefix if it has one, for example
    /// `redirect_uri:https://verifier.example/response`. Holder proofs are
    /// bound to exactly this string.
    pub client_id: String,
    /// Where the wallet posts the response. HTTPS.
    pub response_uri: String,
    /// Fresh for every request and unpredictable: a cryptographically strong
    /// random value with at least 128 bits of entropy, written with letters,
    /// digits, `-`, `.`, `_` and `~`. The length is checked (22 characters or
    /// more); the randomness is the caller's responsibility.
    pub nonce: String,
    /// Returned unchanged by the wallet. Give each transaction its own so
    /// that a response can be matched to it; the same rules as for the nonce.
    /// Required when the query asks for a presentation without a holder
    /// proof (OpenID4VP 5.3): nothing else then ties the response to the
    /// request.
    pub state: Option<String>,
    /// Creation time as Unix seconds, supplied by the host.
    pub now: i64,
    /// How long the wallet may take to answer.
    pub lifetime_secs: u32,
    /// Where the host serves the signed request object
    /// ([`Transaction::request_object`]). With it the request URL only
    /// points there; without it the whole request is in the URL, unsigned.
    pub request_uri: Option<String>,
    /// Ask the wallet to POST to `request_uri` (`request_uri_method=post`),
    /// which lets it send a `wallet_nonce` to be signed into the request.
    pub request_uri_post: bool,
    /// The key the wallet encrypts its response to (`direct_post.jwt`).
    /// `None`: the response is not encrypted.
    pub encryption: Option<EncryptionKey>,
}

/// Default time a wallet has to answer a request.
pub const DEFAULT_REQUEST_LIFETIME_SECS: u32 = 300;

const REDIRECT_URI_PREFIX: &str = "redirect_uri:";
const TRANSACTION_VERSION: u64 = 1;
/// 128 bits written in base64url take 22 characters.
const MIN_TOKEN_CHARS: usize = 22;

fn token_ok(text: &str, minimum: usize) -> bool {
    (minimum..=512).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// One presentation request and what the verifier needs to check its answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Transaction {
    client_id: String,
    response_uri: String,
    nonce: String,
    state: Option<String>,
    query: DcqlQuery,
    created_at: i64,
    expires_at: i64,
    used: bool,
    request_uri: Option<String>,
    request_uri_post: bool,
    encryption: Option<EncryptionKey>,
}

/// An `https` URL with a host, no fragment, in printable ASCII.
fn https_url_ok(url: &str) -> bool {
    let host_ok =
        url.strip_prefix("https://").and_then(|rest| rest.split(['/', '?']).next()).is_some_and(|authority| {
            let host = authority.rsplit('@').next().unwrap_or_default();
            host.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric() || b == b'[')
        });
    host_ok && url.len() <= 2048 && url.bytes().all(|b| (0x21..0x7f).contains(&b)) && !url.contains('#')
}

/// The host of an `https` URL, without user information and port.
fn https_host(url: &str) -> Option<&str> {
    let authority = url.strip_prefix("https://")?.split(['/', '?']).next()?;
    let host = authority.rsplit('@').next()?;
    Some(host.rsplit_once(':').map_or(host, |(name, _)| name))
}

impl Transaction {
    /// Start a transaction that asks for `query`.
    pub fn new(query: DcqlQuery, options: RequestOptions) -> Result<Self, RequestError> {
        let RequestOptions {
            client_id,
            response_uri,
            nonce,
            state,
            now,
            lifetime_secs,
            request_uri,
            request_uri_post,
            encryption,
        } = options;
        let printable = |text: &str| text.bytes().all(|b| (0x21..0x7f).contains(&b));
        if client_id.is_empty() || client_id.len() > 2048 || !printable(&client_id) {
            return request_error("the client identifier is empty or contains spaces or non-ASCII characters");
        }
        if !https_url_ok(&response_uri) {
            return request_error("the response URI must be an https URL with a host and without a fragment");
        }
        if request_uri.as_deref().is_some_and(|uri| !https_url_ok(uri)) {
            return request_error("the request URI must be an https URL with a host and without a fragment");
        }
        // A request object is signed; whether a request can or must be
        // signed follows from the client identifier prefix.
        if client_id.starts_with(REDIRECT_URI_PREFIX) && request_uri.is_some() {
            return request_error(
                "requests with the redirect_uri client identifier prefix cannot be signed, so they cannot be passed \
                 by request_uri; leave the request URI out",
            );
        }
        if openid4vp_keys::needs_signature(&client_id) && request_uri.is_none() {
            return request_error(
                "this client identifier prefix needs a signed request: give the request URI where the request \
                 object will be served",
            );
        }
        if request_uri_post && request_uri.is_none() {
            return request_error("request_uri_method=post needs a request URI");
        }
        if let Some(name) = openid4vp_keys::san_dns_name(&client_id) {
            if https_host(&response_uri).is_none_or(|host| !host.eq_ignore_ascii_case(name)) {
                return request_error(
                    "with the x509_san_dns client identifier prefix, the host of the response URI must be that DNS name",
                );
            }
        }
        if let Some(value) = client_id.strip_prefix(REDIRECT_URI_PREFIX) {
            if value != response_uri {
                return request_error(
                    "with the redirect_uri client identifier prefix, the identifier must be the response URI",
                );
            }
        }
        if !token_ok(&nonce, MIN_TOKEN_CHARS) {
            return request_error("the nonce must be at least 22 characters of letters, digits, '-', '.', '_' and '~'");
        }
        if state.as_deref().is_some_and(|state| !token_ok(state, MIN_TOKEN_CHARS)) {
            return request_error("the state must be at least 22 characters of letters, digits, '-', '.', '_' and '~'");
        }
        if state.is_none() && query.credentials.iter().any(|c| !c.require_holder_binding) {
            return request_error("a request for a presentation without a holder proof needs a state");
        }
        if lifetime_secs == 0 {
            return request_error("the lifetime must not be zero");
        }
        Ok(Transaction {
            client_id,
            response_uri,
            nonce,
            state,
            query,
            created_at: now,
            expires_at: now.saturating_add(i64::from(lifetime_secs)),
            used: false,
            request_uri,
            request_uri_post,
            encryption,
        })
    }

    /// Where the signed request object is served, if the request is passed
    /// by reference.
    pub fn request_uri(&self) -> Option<&str> {
        self.request_uri.as_deref()
    }

    /// Whether the wallet is asked to encrypt its response.
    pub fn is_response_encrypted(&self) -> bool {
        self.encryption.is_some()
    }

    /// The key identifier (`kid`) of the response encryption key. A wallet
    /// puts it into the header of its encrypted response, so a host that
    /// shares one response URI between requests can find the transaction
    /// of a response by it.
    pub fn response_key_id(&self) -> Option<&str> {
        self.encryption.as_ref().map(EncryptionKey::kid)
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn response_uri(&self) -> &str {
        &self.response_uri
    }

    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    pub fn state(&self) -> Option<&str> {
        self.state.as_deref()
    }

    pub fn query(&self) -> &DcqlQuery {
        &self.query
    }

    /// Unix seconds after which a response is no longer accepted.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// Whether a response to this transaction was already evaluated.
    pub fn is_used(&self) -> bool {
        self.used
    }

    /// The transaction as JSON, for the host to store. It holds the nonce
    /// and, for an encrypted response, the private key that decrypts it:
    /// keep it on the verifier's side, and do not log it.
    pub fn to_json(&self) -> Value {
        let mut value = json!({
            "version": TRANSACTION_VERSION,
            "clientId": self.client_id,
            "responseUri": self.response_uri,
            "nonce": self.nonce,
            "state": self.state,
            "dcqlQuery": self.query.to_json(),
            "createdAt": self.created_at,
            "expiresAt": self.expires_at,
            "used": self.used,
        });
        // Present only when used, so that plain transactions keep their shape.
        if let Some(uri) = &self.request_uri {
            value["requestUri"] = json!(uri);
            value["requestUriMethod"] = json!(if self.request_uri_post { "post" } else { "get" });
        }
        if let Some(key) = &self.encryption {
            value["responseEncryptionKey"] = key.to_json();
        }
        value
    }

    /// Compact JSON text of [`Transaction::to_json`].
    pub fn to_json_string(&self) -> String {
        self.to_json().to_string()
    }

    /// Read a transaction written by [`Transaction::to_json`].
    pub fn from_json(text: &str) -> Result<Self, RequestError> {
        let invalid = || RequestError("the stored transaction is not valid".into());
        if text.len() > 256 * 1024 {
            return Err(invalid());
        }
        let object = json::parse_object(text.as_bytes(), 20).map_err(|_| invalid())?;
        if object.get("version").and_then(Value::as_u64) != Some(TRANSACTION_VERSION) {
            return request_error("the stored transaction has an unknown version");
        }
        let string = |key: &str| object.get(key).and_then(Value::as_str).map(str::to_string).ok_or_else(invalid);
        let integer = |key: &str| object.get(key).and_then(Value::as_i64).ok_or_else(invalid);
        let state = match object.get("state") {
            None | Some(Value::Null) => None,
            Some(Value::String(state)) => Some(state.clone()),
            Some(_) => return Err(invalid()),
        };
        let (created_at, expires_at) = (integer("createdAt")?, integer("expiresAt")?);
        let lifetime = u32::try_from(expires_at.saturating_sub(created_at)).map_err(|_| invalid())?;
        let query = DcqlQuery::from_value(object.get("dcqlQuery").ok_or_else(invalid)?)?;
        let request_uri = match object.get("requestUri") {
            None | Some(Value::Null) => None,
            Some(Value::String(uri)) => Some(uri.clone()),
            Some(_) => return Err(invalid()),
        };
        let request_uri_post = match object.get("requestUriMethod").map(Value::as_str) {
            None | Some(Some("get")) => false,
            Some(Some("post")) => true,
            Some(_) => return Err(invalid()),
        };
        let encryption = match object.get("responseEncryptionKey") {
            None | Some(Value::Null) => None,
            Some(value) => Some(EncryptionKey::from_json(value).ok_or_else(invalid)?),
        };
        let mut transaction = Transaction::new(
            query,
            RequestOptions {
                client_id: string("clientId")?,
                response_uri: string("responseUri")?,
                nonce: string("nonce")?,
                state,
                now: created_at,
                lifetime_secs: lifetime,
                request_uri,
                request_uri_post,
                encryption,
            },
        )?;
        transaction.used = object.get("used").and_then(Value::as_bool).ok_or_else(invalid)?;
        Ok(transaction)
    }

    /// The parameters of the authorization request. They are also the claims
    /// of a request object: to sign one (required for every client identifier
    /// prefix other than `redirect_uri`), the host adds what its prefix
    /// demands and signs with its own key.
    pub fn request_parameters(&self) -> Map<String, Value> {
        // Only what this build verifies is advertised. Identifiers are
        // fully specified (B.3.4): Ed25519, not the polymorphic EdDSA.
        let asks = |format: &str| format_supported(format) && self.query.credentials.iter().any(|c| c.format == format);
        let mut formats = Map::new();
        if asks(FORMAT_SD_JWT) {
            let algorithms = json!(["ES256", "ES384", "Ed25519"]);
            formats.insert(
                FORMAT_SD_JWT.into(),
                json!({"sd-jwt_alg_values": algorithms, "kb-jwt_alg_values": algorithms}),
            );
        }
        if asks(FORMAT_MDOC) {
            // COSE `alg` values as they appear in headers, and their fully
            // specified forms (B.2.2).
            let algorithms = json!([-7, -9, -35, -51, -8, -19]);
            formats.insert(
                FORMAT_MDOC.into(),
                json!({"issuerauth_alg_values": algorithms, "deviceauth_alg_values": algorithms}),
            );
        }
        let mut m = Map::new();
        m.insert("response_type".into(), json!("vp_token"));
        m.insert("client_id".into(), json!(self.client_id));
        m.insert(
            "response_mode".into(),
            json!(if self.encryption.is_some() { "direct_post.jwt" } else { "direct_post" }),
        );
        m.insert("response_uri".into(), json!(self.response_uri));
        m.insert("nonce".into(), json!(self.nonce));
        if let Some(state) = &self.state {
            m.insert("state".into(), json!(state));
        }
        m.insert("dcql_query".into(), self.query.to_json());
        let mut metadata = Map::new();
        metadata.insert("vp_formats_supported".into(), Value::Object(formats));
        if let Some(key) = &self.encryption {
            // 8.3: the wallet encrypts to a key of this set with ECDH-ES and
            // one of the listed content encryption algorithms.
            metadata.insert("jwks".into(), json!({"keys": [key.public_jwk()]}));
            metadata.insert("encrypted_response_enc_values_supported".into(), json!(ENC_VALUES));
        }
        m.insert("client_metadata".into(), Value::Object(metadata));
        m
    }

    /// Compact JSON text of [`Transaction::request_parameters`].
    pub fn request_parameters_json(&self) -> String {
        Value::Object(self.request_parameters()).to_string()
    }

    /// The request as a URL to show the wallet: `endpoint` (for example
    /// `openid4vp://`, `haip-vp://` or a wallet's HTTPS authorization
    /// endpoint) followed by the parameters. With a request URI, these are
    /// only the client identifier and where to fetch the signed request
    /// object; without one, every parameter is in the URL, unsigned, which
    /// can be long for a QR code.
    ///
    /// When the wallet is asked to POST to the request URI, the URL also
    /// carries `client_metadata` without the response encryption key (5.1):
    /// the formats and algorithms this verifier takes, so that the wallet
    /// can limit the `wallet_metadata` it sends. It is unsigned and only a
    /// hint; what the wallet acts on is the request object. A client
    /// identifier without the `x509_hash:` or `x509_san_dns:` prefix is
    /// taken to be one the wallet already has metadata for (5.9.2), and
    /// gets no such hint.
    pub fn request_url(&self, endpoint: &str) -> String {
        let text = |text: &str| text.to_string();
        if let Some(request_uri) = &self.request_uri {
            let mut parameters =
                vec![(text("client_id"), self.client_id.clone()), (text("request_uri"), request_uri.clone())];
            if self.request_uri_post {
                parameters.push((text("request_uri_method"), text("post")));
            }
            let by_certificate = ["x509_hash:", "x509_san_dns:"].iter().any(|p| self.client_id.starts_with(p));
            if self.request_uri_post && by_certificate {
                let mut metadata = match self.request_parameters().remove("client_metadata") {
                    Some(Value::Object(metadata)) => metadata,
                    _ => Map::new(),
                };
                // The key of this response belongs in the signed request only.
                metadata.remove("jwks");
                parameters.push((text("client_metadata"), Value::Object(metadata).to_string()));
            }
            return join_url(endpoint, &parameters);
        }
        let parameters: Vec<(String, String)> = self
            .request_parameters()
            .into_iter()
            .map(|(key, value)| match value {
                Value::String(text) => (key, text),
                other => (key, other.to_string()),
            })
            .collect();
        join_url(endpoint, &parameters)
    }

    /// The signed request object to serve at the request URI, with the media
    /// type `application/oauth-authz-req+jwt`: a JWT (`typ`
    /// `oauth-authz-req+jwt`, the signer's certificate chain in `x5c`) whose
    /// claims are the request parameters.
    ///
    /// `wallet_nonce` is what the wallet sent when it fetched the request
    /// with POST; it is signed into the request (5.10).
    pub fn request_object(
        &self,
        signer: &RequestSigner,
        wallet_nonce: Option<&str>,
        crypto: &dyn CryptoProvider,
    ) -> Result<String, RequestError> {
        if self.request_uri.is_none() {
            return request_error("this transaction passes its request in the URL; it has no request object");
        }
        if self.used {
            return request_error("the transaction was already answered");
        }
        signer.matches(&self.client_id, crypto)?;
        let mut claims = self.request_parameters();
        // 5.8: the audience of a request to a wallet that is not discovered dynamically.
        claims.insert("aud".into(), json!("https://self-issued.me/v2"));
        claims.insert("iat".into(), json!(self.created_at));
        claims.insert("exp".into(), json!(self.expires_at));
        if let Some(wallet_nonce) = wallet_nonce {
            // 5.10: any string the wallet chose; it is only echoed.
            if wallet_nonce.is_empty() || wallet_nonce.len() > 512 {
                return request_error("the wallet nonce is empty or longer than 512 bytes");
            }
            claims.insert("wallet_nonce".into(), json!(wallet_nonce));
        }
        signer.sign(&claims, crypto)
    }

    /// The ISO 18013-5 `SessionTranscript` an mdoc presentation for this
    /// transaction is bound to (OpenID4VP 1.0, B.2.6.1).
    pub(crate) fn session_transcript(&self, crypto: &dyn CryptoProvider) -> Vec<u8> {
        let mut info = vec![0x84];
        cbor_text(&mut info, &self.client_id);
        cbor_text(&mut info, &self.nonce);
        match &self.encryption {
            // B.2.6.1: the thumbprint of the key the response is encrypted to.
            Some(key) => {
                let thumbprint = key.thumbprint();
                cbor_head(&mut info, 2, thumbprint.len());
                info.extend_from_slice(&thumbprint);
            }
            None => info.push(0xf6),
        }
        cbor_text(&mut info, &self.response_uri);
        let hash = crypto.digest(HashAlgorithm::Sha256, &info);
        let mut transcript = vec![0x83, 0xf6, 0xf6, 0x82];
        cbor_text(&mut transcript, "OpenID4VPHandover");
        cbor_head(&mut transcript, 2, hash.len());
        transcript.extend_from_slice(&hash);
        transcript
    }
}

fn cbor_head(out: &mut Vec<u8>, major: u8, length: usize) {
    let major = major << 5;
    match length {
        0..=23 => out.push(major | length as u8),
        24..=0xff => out.extend_from_slice(&[major | 24, length as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend_from_slice(&(length as u16).to_be_bytes());
        }
        _ => {
            out.push(major | 26);
            out.extend_from_slice(&(length as u32).to_be_bytes());
        }
    }
}

fn cbor_text(out: &mut Vec<u8>, text: &str) {
    cbor_head(out, 3, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn join_url(endpoint: &str, parameters: &[(String, String)]) -> String {
    let query: Vec<String> =
        parameters.iter().map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value))).collect();
    // A fragment stays at the end.
    let (endpoint, fragment) = match endpoint.find('#') {
        Some(at) => endpoint.split_at(at),
        None => (endpoint, ""),
    };
    let separator = match endpoint {
        e if e.ends_with('?') || e.ends_with('&') => "",
        e if e.contains('?') => "&",
        _ => "?",
    };
    format!("{endpoint}{separator}{}{fragment}", query.join("&"))
}

// ---------------------------------------------------------------------------
// A query for a policy

/// The authority key identifiers (base64url) that every credential of
/// `issuer` is verified under, or `None` when that cannot be said: the
/// issuer is also registered by a key or a DID, which no certificate
/// authority vouches for, or one of its certificates does not state the
/// identifier.
fn authority_key_ids(issuer: &crate::trust::TrustedIssuer) -> Option<Vec<String>> {
    #[cfg(feature = "x509")]
    {
        let by_did = issuer.credential_issuer.as_deref().is_some_and(|id| id.starts_with("did:"));
        if !issuer.keys.is_empty() || by_did || issuer.certificates.is_empty() {
            return None;
        }
        let mut ids: Vec<String> = Vec::new();
        for certificate in &issuer.certificates {
            // An identifier is 20 bytes by custom. One that is far longer,
            // or more of them than a query holds, is not written at all.
            let id = b64::url_encode(certificate.authority_key_id().filter(|id| id.len() <= 64)?);
            if !ids.contains(&id) {
                if ids.len() == 64 {
                    return None;
                }
                ids.push(id);
            }
        }
        Some(ids)
    }
    #[cfg(not(feature = "x509"))]
    {
        let _ = issuer;
        None
    }
}

fn path_of(format: &str, claim: &str) -> Option<Vec<PathElement>> {
    let key = |text: &str| PathElement::Key(text.to_string());
    if format == FORMAT_MDOC {
        let (namespace, element) = claim.rsplit_once('/')?;
        return (!namespace.is_empty() && !element.is_empty()).then(|| vec![key(namespace), key(element)]);
    }
    // A profile reads a top-level claim by its name, dots included.
    Some(vec![key(claim)])
}

/// The DCQL query that asks for exactly what `policy` needs, from the issuers
/// the trust store registers: the attribute that states the student status,
/// the date it holds until where the profile has one, and for
/// `student.person` a name or a portrait. Nothing else is requested.
///
/// With `trusted_authorities` the query also names the certificate
/// authorities of the issuers (`trusted_authorities` of type `aki`), so that
/// a wallet does not offer a credential the trust store would refuse. That
/// is only written for a kind of credential whose every issuer is registered
/// by certificates alone, each stating the key identifier: the query must
/// never rule out an issuer the trust store accepts.
pub fn query_for_policy(
    policy: &Policy,
    trust: &TrustStore,
    now: i64,
    clock_skew_secs: u32,
    trusted_authorities: bool,
) -> Result<DcqlQuery, RequestError> {
    let mut credentials: Vec<CredentialQuery> = Vec::new();
    // For each of `credentials`: the authority key identifiers of its
    // issuers, or `None` when one of them cannot be named that way.
    let mut authorities: Vec<Option<Vec<String>>> = Vec::new();
    for pack in trust.packs.iter().filter(|pack| pack.usable_at(now, i64::from(clock_skew_secs))) {
        for issuer in &pack.issuers {
            if policy.institution.as_deref().is_some_and(|wanted| wanted != issuer.id) {
                continue;
            }
            let issuer_authorities = if trusted_authorities { authority_key_ids(issuer) } else { None };
            for rule in &issuer.credentials {
                let format = rule.format.as_str();
                if !matches!(format, FORMAT_SD_JWT | FORMAT_MDOC) {
                    continue;
                }
                let Some(profile) = rule.profile.as_deref().and_then(|id| pack.profiles.iter().find(|p| p.id == id))
                else {
                    continue;
                };
                let claim = |attribute: &str, with_values: bool| -> Option<ClaimQuery> {
                    let rule = profile.attribute(attribute)?;
                    let simple = |v: &Value| v.is_string() || v.is_boolean() || v.as_i64().is_some();
                    Some(ClaimQuery {
                        id: Some(attribute.to_string()),
                        path: path_of(format, &rule.claim)?,
                        values: rule
                            .accepted
                            .clone()
                            .filter(|values| with_values && values.len() <= 64 && values.iter().all(simple)),
                        intent_to_retain: (format == FORMAT_MDOC).then_some(false),
                    })
                };
                let Some(eligibility) = claim("studentEligibility", true) else { continue };
                let until = claim("validUntil", false);
                let identifying: Vec<ClaimQuery> = if policy.require_identifying_attribute {
                    ["fullName", "portrait"].into_iter().filter_map(|id| claim(id, false)).collect()
                } else {
                    Vec::new()
                };
                if policy.require_identifying_attribute && identifying.is_empty() {
                    continue;
                }
                // Alternatives in the order of preference (6.4.1): the wallet
                // returns the first it can satisfy, so the smallest comes
                // first. The policy accepts the credential's own expiry as
                // the end of validity; the stated date is only asked for as
                // an alternative.
                let mut sets: Vec<Vec<String>> = Vec::new();
                let who: Vec<Option<&ClaimQuery>> =
                    if identifying.is_empty() { vec![None] } else { identifying.iter().map(Some).collect() };
                for with_until in [false, true] {
                    if with_until && until.is_none() {
                        continue;
                    }
                    for person in &who {
                        let mut set = vec!["studentEligibility".to_string()];
                        set.extend(person.and_then(|claim| claim.id.clone()));
                        if with_until {
                            set.push("validUntil".to_string());
                        }
                        sets.push(set);
                    }
                }
                let mut claims = vec![eligibility];
                claims.extend(identifying);
                claims.extend(until);
                if sets.len() == 1 {
                    sets.clear();
                }
                let mut meta = Map::new();
                if format == FORMAT_MDOC {
                    meta.insert("doctype_value".into(), json!(rule.credential_type));
                } else {
                    meta.insert("vct_values".into(), json!([rule.credential_type]));
                }
                let candidate = CredentialQuery {
                    id: String::new(),
                    format: format.to_string(),
                    multiple: false,
                    meta,
                    require_holder_binding: policy.require_holder_binding,
                    claims,
                    claim_sets: sets,
                    trusted_authorities: Vec::new(),
                };
                // The same request for another type of SD-JWT VC joins the
                // existing query; an identical one is not repeated.
                let same = |c: &CredentialQuery| {
                    c.format == candidate.format
                        && c.claims == candidate.claims
                        && c.claim_sets == candidate.claim_sets
                        && (format == FORMAT_SD_JWT || c.meta == candidate.meta)
                };
                // Another issuer of the same thing adds its authorities, or
                // makes them unnameable.
                let join = |kept: &mut Option<Vec<String>>| match (kept.as_mut(), &issuer_authorities) {
                    (Some(kept), Some(more)) => {
                        for id in more {
                            if !kept.contains(id) {
                                kept.push(id.clone());
                            }
                        }
                    }
                    _ => *kept = None,
                };
                match credentials.iter().position(same) {
                    Some(at) if format == FORMAT_SD_JWT => {
                        if let Some(Value::Array(types)) = credentials[at].meta.get_mut("vct_values") {
                            let wanted = json!(rule.credential_type);
                            if !types.contains(&wanted) {
                                types.push(wanted);
                            }
                        }
                        join(&mut authorities[at]);
                    }
                    Some(at) => join(&mut authorities[at]),
                    _ => {
                        credentials.push(candidate);
                        authorities.push(issuer_authorities.clone());
                    }
                }
            }
        }
    }
    if credentials.is_empty() {
        return request_error("the trust store registers no SD-JWT VC or mdoc credential that this policy can ask for");
    }
    if credentials.len() > 32 {
        return request_error("the trust store registers too many kinds of credential for one request");
    }
    for (index, (credential, authorities)) in credentials.iter_mut().zip(authorities).enumerate() {
        credential.id = format!("student_{index}");
        if let Some(values) = authorities.filter(|values| values.len() <= 64) {
            credential.trusted_authorities = vec![TrustedAuthority { kind: AUTHORITY_AKI.to_string(), values }];
        }
    }
    // Any one of them answers the request.
    let credential_sets = if credentials.len() > 1 {
        vec![CredentialSet { options: credentials.iter().map(|c| vec![c.id.clone()]).collect(), required: true }]
    } else {
        Vec::new()
    };
    // The same rules as for a query the caller wrote, so that the stored
    // transaction can always be read back.
    let query = DcqlQuery { credentials, credential_sets };
    DcqlQuery::from_value(&query.to_json())
        .map_err(|error| RequestError(format!("the trust store's profiles do not make a valid query: {error}")))
}

// ---------------------------------------------------------------------------
// The response

/// What the wallet sent to the response URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseInput {
    /// The body of the POST, `application/x-www-form-urlencoded`.
    Form(String),
    /// The same parameters as a JSON object, `vp_token` being an object or
    /// its JSON text.
    Json(String),
}

/// One presentation of the response.
#[derive(Debug, Clone, PartialEq)]
pub struct PresentedCredential {
    /// The credential query it answers.
    pub query_id: String,
    /// Position among the presentations for that query.
    pub index: usize,
    /// Whether it is what the query asked for.
    pub query_state: CheckState,
    pub query_code: ReasonCode,
    pub query_detail: Option<String>,
    /// The `verify` report of the presentation.
    pub report: Report,
}

/// The outcome of [`verify_response`].
#[derive(Debug, Clone, PartialEq)]
pub struct ResponseReport {
    pub schema_version: u32,
    pub verdict: Verdict,
    /// Why the verdict is what it is.
    pub code: ReasonCode,
    /// Developer-facing English explanation. Never contains claim values.
    pub detail: Option<String>,
    pub policy_id: String,
    pub policy_version: u32,
    pub credentials: Vec<PresentedCredential>,
    pub verified_at: i64,
    pub core_version: String,
}

impl ResponseReport {
    /// Serialize to the public JSON shape (`schemaVersion` 1).
    pub fn to_json(&self) -> Value {
        let credentials: Vec<Value> = self
            .credentials
            .iter()
            .map(|c| {
                json!({
                    "queryId": c.query_id,
                    "index": c.index,
                    "query": {"state": c.query_state.as_str(), "code": c.query_code.as_str(), "detail": c.query_detail},
                    "report": c.report.to_json(),
                })
            })
            .collect();
        json!({
            "schemaVersion": self.schema_version,
            "kind": "openid4vp_response",
            "verdict": self.verdict.as_str(),
            "code": self.code.as_str(),
            "detail": self.detail,
            "policyId": self.policy_id,
            "policyVersion": self.policy_version,
            "credentials": credentials,
            "verifiedAt": time::format_rfc3339(self.verified_at),
            "coreVersion": self.core_version,
        })
    }

    /// Compact JSON text of [`ResponseReport::to_json`].
    pub fn to_json_string(&self) -> String {
        self.to_json().to_string()
    }
}

fn form_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = text.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            other => out.push(other),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

struct Parsed {
    vp_token: Option<Value>,
    state: Option<String>,
    error: Option<String>,
    /// `direct_post.jwt`: the encrypted response.
    response: Option<String>,
}

fn parse_response(input: &ResponseInput, max_depth: usize) -> Option<Parsed> {
    let mut parsed = Parsed { vp_token: None, state: None, error: None, response: None };
    let mut token_text: Option<String> = None;
    match input {
        ResponseInput::Form(body) => {
            for pair in body.trim().split('&').filter(|pair| !pair.is_empty()) {
                let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                let (key, value) = (form_decode(key)?, form_decode(value)?);
                let slot = match key.as_str() {
                    "vp_token" => &mut token_text,
                    "state" => &mut parsed.state,
                    "error" => &mut parsed.error,
                    "response" => &mut parsed.response,
                    _ => continue,
                };
                // A parameter given twice is ambiguous.
                if slot.replace(value).is_some() {
                    return None;
                }
            }
        }
        ResponseInput::Json(text) => {
            let object = json::parse_object(text.as_bytes(), max_depth).ok()?;
            let string = |key: &str| match object.get(key) {
                None | Some(Value::Null) => Some(None),
                Some(Value::String(text)) => Some(Some(text.clone())),
                Some(_) => None,
            };
            parsed.state = string("state")?;
            parsed.error = string("error")?;
            parsed.response = string("response")?;
            match object.get("vp_token") {
                None | Some(Value::Null) => {}
                Some(Value::String(text)) => token_text = Some(text.clone()),
                Some(other) => parsed.vp_token = Some(other.clone()),
            }
        }
    }
    if let Some(text) = token_text {
        parsed.vp_token = Some(json::parse(text.as_bytes(), max_depth).ok()?);
    }
    Some(parsed)
}

/// The response parameters, decrypted if the wallet encrypted them. `Ok`
/// also says whether they came encrypted. Nothing here depends on, or
/// changes, whether the transaction was used.
fn open_response(
    transaction: &Transaction,
    response: &ResponseInput,
    options: &VerifyOptions,
    crypto: &dyn CryptoProvider,
) -> Result<(Parsed, bool), (ReasonCode, &'static str)> {
    let size = match response {
        ResponseInput::Form(text) | ResponseInput::Json(text) => text.len(),
    };
    if size > options.limits.max_input_bytes {
        return Err((ReasonCode::LimitExceeded, "the response is larger than the input limit"));
    }
    let malformed = (ReasonCode::ResponseMalformed, "the response parameters cannot be read");
    let outer = parse_response(response, options.limits.max_depth).ok_or(malformed)?;
    let Some(jwe) = &outer.response else { return Ok((outer, false)) };
    if outer.vp_token.is_some() || outer.error.is_some() {
        return Err((ReasonCode::ResponseMalformed, "the response is both encrypted and not"));
    }
    let Some(key) = &transaction.encryption else {
        return Err((
            ReasonCode::ResponseDecryptionFailed,
            "the response is encrypted, but this transaction did not ask for that and has no key",
        ));
    };
    let plain = openid4vp_keys::decrypt(jwe, key, options.limits.max_depth, crypto)
        .map_err(|detail| (ReasonCode::ResponseDecryptionFailed, detail))?;
    // 8.3: the payload is a JSON object with the response parameters.
    let text = String::from_utf8(plain)
        .map_err(|_| (ReasonCode::ResponseMalformed, "the decrypted response is not UTF-8 text"))?;
    let mut inner = parse_response(&ResponseInput::Json(text), options.limits.max_depth)
        .ok_or((ReasonCode::ResponseMalformed, "the decrypted response is not a JSON object of parameters"))?;
    if inner.response.is_some() {
        return Err((ReasonCode::ResponseMalformed, "the decrypted response contains another encrypted response"));
    }
    // The specification does not say whether `state` travels inside or
    // beside the JWE. Either is accepted; if both are there they must agree.
    inner.state = match (outer.state, inner.state) {
        (Some(outside), Some(inside)) if outside != inside => {
            return Err((
                ReasonCode::ResponseStateMismatch,
                "the state beside the encrypted response differs from the one inside",
            ));
        }
        (outside, inside) => inside.or(outside),
    };
    Ok((inner, true))
}

/// The presentations that answer one credential query.
type Presented<'a> = (&'a CredentialQuery, Vec<&'a Value>);

/// The presentations of a `vp_token`, per credential query, in the order of
/// the query. `Err` says why the token is not acceptable as a whole.
fn presentations<'a>(
    token: &'a Value,
    query: &'a DcqlQuery,
    limit: usize,
) -> Result<Vec<Presented<'a>>, (ReasonCode, &'static str)> {
    let malformed = |detail| (ReasonCode::ResponseMalformed, detail);
    let object = token.as_object().ok_or(malformed("vp_token is not a JSON object"))?;
    if object.keys().any(|key| query.credential(key).is_none()) {
        return Err((
            ReasonCode::ResponseUnexpectedCredential,
            "vp_token answers a credential query that was not asked",
        ));
    }
    let mut out = Vec::new();
    let mut total = 0usize;
    for credential in &query.credentials {
        let Some(value) = object.get(&credential.id) else { continue };
        let items = value
            .as_array()
            .filter(|items| !items.is_empty())
            .ok_or(malformed("a vp_token entry is not a non-empty array of presentations"))?;
        if items.iter().any(|item| !(item.is_string() || item.is_object())) {
            return Err(malformed("a presentation is neither a string nor an object"));
        }
        if items.len() > 1 && !credential.multiple {
            return Err((
                ReasonCode::ResponseTooManyPresentations,
                "several presentations answer a credential query that asked for one",
            ));
        }
        total += items.len();
        if total > limit {
            return Err((ReasonCode::LimitExceeded, "too many presentations in the response"));
        }
        out.push((credential, items.iter().collect()));
    }
    Ok(out)
}

/// The input and options `verify` gets for one presentation.
fn presentation_input(
    transaction: &Transaction,
    credential: &CredentialQuery,
    value: &Value,
    options: &VerifyOptions,
    crypto: &dyn CryptoProvider,
) -> (CredentialInput, VerifyOptions) {
    let mut options = options.clone();
    let age = options.now.saturating_sub(transaction.created_at).max(0);
    let mut context = PresentationContext::new()
        .nonce(transaction.nonce.clone())
        .audience(transaction.client_id.clone())
        // A holder proof older than the request cannot answer it.
        .max_age_secs(u32::try_from(age).unwrap_or(u32::MAX));
    let text = match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let input = match credential.format.as_str() {
        FORMAT_MDOC => {
            context.session_transcript = Some(transaction.session_transcript(crypto));
            context.device_response_only = true;
            options.format_hint = Some(FormatHint::Mdoc);
            // B.2.5: base64url without padding of the DeviceResponse. Other
            // encodings that `verify` reads from a file (hex, base64) are
            // not presentations: they are replaced by text that no decoder
            // accepts, so that they fail as malformed.
            b64::url_decode(&text).map_or(CredentialInput::Text("(not base64url)".to_string()), CredentialInput::Bytes)
        }
        FORMAT_SD_JWT => {
            options.format_hint = Some(FormatHint::SdJwt);
            CredentialInput::Text(text)
        }
        _ => {
            options.format_hint = None;
            CredentialInput::Text(text)
        }
    };
    options.presentation = Some(context);
    (input, options)
}

/// Why a response is not evaluated against the transaction, apart from the
/// transaction having been used: another state, the time, a wallet error.
fn transaction_problem(
    transaction: &Transaction,
    parsed: &Parsed,
    options: &VerifyOptions,
) -> Option<(ReasonCode, &'static str)> {
    if transaction.state.is_some() && parsed.state != transaction.state {
        return Some((ReasonCode::ResponseStateMismatch, "the state is not the one of this transaction"));
    }
    let skew = i64::from(options.clock_skew_secs);
    if options.now > transaction.expires_at.saturating_add(skew) {
        return Some((ReasonCode::TransactionExpired, "the response arrived after the request expired"));
    }
    if options.now < transaction.created_at.saturating_sub(skew) {
        return Some((ReasonCode::TransactionExpired, "the verification time is before the request was made"));
    }
    if parsed.error.is_some() {
        return Some((ReasonCode::ResponseErrorReturned, "the wallet answered with an error"));
    }
    None
}

/// URLs of the status lists [`verify_response`] needs for this response and
/// that `options.resources` does not hold yet. Does not use up the
/// transaction: call it first, fetch, then verify once.
pub fn response_required_resources(
    transaction: &Transaction,
    response: &ResponseInput,
    trust: &TrustStore,
    options: &VerifyOptions,
    crypto: &dyn CryptoProvider,
) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    let Ok((parsed, encrypted)) = open_response(transaction, response, options, crypto) else { return urls };
    // Nothing is fetched for a response that will not be evaluated.
    if transaction.used
        || transaction_problem(transaction, &parsed, options).is_some()
        || (transaction.encryption.is_some() && !encrypted)
    {
        return urls;
    }
    let Some(token) = parsed.vp_token else { return urls };
    let Ok(groups) = presentations(&token, &transaction.query, options.limits.max_embedded_credentials) else {
        return urls;
    };
    for (credential, items) in groups {
        for value in items {
            let (input, options) = presentation_input(transaction, credential, value, options, crypto);
            for url in verify::required_resources(&input, trust, &options, crypto) {
                if !urls.contains(&url) {
                    urls.push(url);
                }
            }
        }
    }
    urls
}

/// Decide whether `response` answers `transaction` and satisfies `policy`.
///
/// This never fails: every outcome is a [`ResponseReport`]. The transaction
/// is marked as used unless the response does not belong to it (its `state`
/// differs); store it again afterwards. `options.presentation` and
/// `options.format_hint` are ignored: both follow from the transaction.
pub fn verify_response(
    transaction: &mut Transaction,
    response: &ResponseInput,
    policy: &Policy,
    trust: &TrustStore,
    options: &VerifyOptions,
    crypto: &dyn CryptoProvider,
) -> ResponseReport {
    let mut report = ResponseReport {
        schema_version: REPORT_SCHEMA_VERSION,
        verdict: Verdict::Rejected,
        code: ReasonCode::ResponseMalformed,
        detail: None,
        policy_id: policy.id().to_string(),
        policy_version: POLICY_VERSION,
        credentials: Vec::new(),
        verified_at: options.now,
        core_version: crate::CORE_VERSION.to_string(),
    };
    let reject = |mut report: ResponseReport, code: ReasonCode, detail: &str| {
        report.verdict = Verdict::Rejected;
        report.code = code;
        report.detail = Some(detail.to_string());
        report
    };

    // Checked first: a used transaction no longer holds its decryption key.
    if transaction.used {
        return reject(
            report,
            ReasonCode::TransactionAlreadyUsed,
            "a response to this transaction was already evaluated",
        );
    }
    // A response that cannot be read or decrypted says nothing about this
    // transaction, and does not use it up: anyone can post garbage.
    let (parsed, encrypted) = match open_response(transaction, response, options, crypto) {
        Ok(opened) => opened,
        Err((code, detail)) => return reject(report, code, detail),
    };
    // A response for another transaction says nothing about this one, and
    // must not use it up.
    if let Some((ReasonCode::ResponseStateMismatch, detail)) = transaction_problem(transaction, &parsed, options) {
        return reject(report, ReasonCode::ResponseStateMismatch, detail);
    }
    transaction.used = true;
    // The key has done its work: what the host stores from here on cannot
    // decrypt this response, should someone have kept a copy of it.
    if let Some(key) = &mut transaction.encryption {
        key.discard_private_key();
    }
    if let Some((code, detail)) = transaction_problem(transaction, &parsed, options) {
        return reject(report, code, detail);
    }
    // 8.3.1: only an error may come back unencrypted when encryption was
    // asked for. Presentations in the clear are not accepted, even valid ones.
    if transaction.encryption.is_some() && !encrypted {
        return reject(
            report,
            ReasonCode::ResponseNotEncrypted,
            "the request asked for an encrypted response and this one is not",
        );
    }
    let Some(token) = parsed.vp_token else {
        return reject(report, ReasonCode::ResponseMalformed, "the response has no vp_token");
    };
    let groups = match presentations(&token, &transaction.query, options.limits.max_embedded_credentials) {
        Ok(groups) => groups,
        Err((code, detail)) => return reject(report, code, detail),
    };

    for (credential, items) in &groups {
        for (index, value) in items.iter().enumerate() {
            let (input, options) = presentation_input(transaction, credential, value, options, crypto);
            let credential_report = verify::verify(&input, policy, trust, &options, crypto);
            let (query_state, query_code, query_detail) = if !credential.supported() {
                (
                    CheckState::Unknown,
                    ReasonCode::DcqlFormatUnsupported,
                    Some("presentations of this format are not evaluated in a response".to_string()),
                )
            } else if credential_report.check(crate::report::CheckId::Format).state != CheckState::Passed {
                (CheckState::NotRun, ReasonCode::NotEvaluated, None)
            } else {
                match credential.check(&credential_report) {
                    Ok(note) => (CheckState::Passed, ReasonCode::DcqlMatch, note),
                    Err((state, code, detail)) => (state, code, Some(detail)),
                }
            };
            report.credentials.push(PresentedCredential {
                query_id: credential.id.clone(),
                index,
                query_state,
                query_code,
                query_detail,
                report: credential_report,
            });
        }
    }

    let failed = |c: &PresentedCredential| c.report.verdict == Verdict::Rejected || c.query_state == CheckState::Failed;
    if report.credentials.iter().any(failed) {
        return reject(report, ReasonCode::ResponseCredentialRejected, "a presented credential was rejected");
    }
    let presented: Vec<&str> = groups.iter().map(|(credential, _)| credential.id.as_str()).collect();
    // A query whose credential sets are all optional is fulfilled by
    // nothing at all, and nothing at all must never be accepted.
    if report.credentials.is_empty() || !transaction.query.fulfilled_by(&presented) {
        return reject(
            report,
            ReasonCode::ResponseRequiredCredentialMissing,
            "the response does not contain every credential the request requires",
        );
    }
    let accepted =
        |c: &PresentedCredential| c.report.verdict == Verdict::Accepted && c.query_state == CheckState::Passed;
    let unsupported = |c: &PresentedCredential| {
        c.report.verdict == Verdict::Unsupported || c.query_code == ReasonCode::DcqlFormatUnsupported
    };
    let (verdict, code, detail) = if report.credentials.iter().all(accepted) {
        (Verdict::Accepted, ReasonCode::ResponseSatisfiesRequest, "every presented credential was accepted")
    } else if report.credentials.iter().any(unsupported) {
        (Verdict::Unsupported, ReasonCode::ResponseCredentialUnsupported, "a presented credential is not supported")
    } else {
        (
            Verdict::Incomplete,
            ReasonCode::ResponseCredentialIncomplete,
            "something a presented credential needs could not be established",
        )
    };
    report.verdict = verdict;
    report.code = code;
    report.detail = Some(detail.to_string());
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> RequestOptions {
        RequestOptions {
            client_id: "redirect_uri:https://verifier.example.org/response".into(),
            response_uri: "https://verifier.example.org/response".into(),
            nonce: "nonce-0123456789abcdef".into(),
            state: Some("state-0123456789abcdef".into()),
            now: 1_000,
            lifetime_secs: 300,
            request_uri: None,
            request_uri_post: false,
            encryption: None,
        }
    }

    fn query() -> DcqlQuery {
        DcqlQuery::parse(r#"{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]}}]}"#).unwrap()
    }

    #[test]
    fn transaction_round_trip_and_validation() {
        let transaction = Transaction::new(query(), options()).unwrap();
        assert_eq!(transaction.expires_at(), 1_300);
        assert_eq!(Transaction::from_json(&transaction.to_json_string()).unwrap(), transaction);
        let bad: [fn(&mut RequestOptions); 8] = [
            |o| o.client_id = String::new(),
            |o| o.client_id = "redirect_uri:https://other.example/response".into(),
            |o| o.response_uri = "http://verifier.example.org/response".into(),
            |o| o.nonce = "short".into(),
            |o| o.nonce = "has space 0123456789abcdef".into(),
            |o| o.state = Some("short".into()),
            |o| o.lifetime_secs = 0,
            |o| o.client_id = "x509_san_dns:verifier example".into(),
        ];
        for change in bad {
            let mut o = options();
            change(&mut o);
            assert!(Transaction::new(query(), o).is_err());
        }
        // An identifier without a prefix (a pre-registered client) is not tied to the response URI.
        let mut o = options();
        o.client_id = "verifier.example.org".into();
        assert!(Transaction::new(query(), o).is_ok());
        assert!(Transaction::from_json("{}").is_err());
        // Without a holder proof, only the state ties a response to the request.
        let unbound = DcqlQuery::parse(
            r#"{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]},
                "require_cryptographic_holder_binding":false}]}"#,
        )
        .unwrap();
        assert!(Transaction::new(unbound.clone(), options()).is_ok());
        assert!(Transaction::new(unbound, RequestOptions { state: None, ..options() }).is_err());
        for uri in ["https://", "https:///path", "https://?x=1", "https://user@/x"] {
            assert!(Transaction::new(query(), RequestOptions { response_uri: uri.into(), ..options() }).is_err());
        }
    }

    #[test]
    fn request_urls() {
        let transaction = Transaction::new(query(), options()).unwrap();
        let url = transaction.request_url("openid4vp://");
        assert!(url.starts_with("openid4vp://?client_id=redirect_uri%3Ahttps%3A%2F%2F"));
        for part in [
            "&response_type=vp_token",
            "&response_mode=direct_post",
            "&response_uri=https%3A%2F%2Fverifier.example.org%2Fresponse",
            "&nonce=nonce-0123456789abcdef",
            "&state=state-0123456789abcdef",
            "&dcql_query=%7B%22credentials",
        ] {
            assert!(url.contains(part), "{part}");
        }
        // Only formats this build verifies are advertised.
        assert_eq!(url.contains("sd-jwt_alg_values"), cfg!(feature = "sd-jwt"));
        assert_eq!(url.contains("Ed25519"), cfg!(feature = "sd-jwt"));
        assert!(!url.contains("mso_mdoc") && !url.contains("EdDSA"));
        let with_fragment = transaction.request_url("https://wallet.example/a#top");
        assert!(with_fragment.starts_with("https://wallet.example/a?client_id=") && with_fragment.ends_with("#top"));
        // By reference: only the client identifier and the request URI.
        let by_reference = |post| RequestOptions {
            client_id: "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk".into(),
            request_uri: Some("https://verifier.example.org/r/1".into()),
            request_uri_post: post,
            ..options()
        };
        let short = Transaction::new(query(), by_reference(false)).unwrap();
        assert_eq!(Transaction::from_json(&short.to_json_string()).unwrap(), short);
        let url = short.request_url("https://wallet.example/authorize?x=1");
        assert!(url.starts_with("https://wallet.example/authorize?x=1&client_id=x509_hash%3A"));
        assert!(url.ends_with("&request_uri=https%3A%2F%2Fverifier.example.org%2Fr%2F1"));
        let posted = Transaction::new(query(), by_reference(true)).unwrap();
        // POST: the capabilities go along, the response encryption key does not.
        let url = posted.request_url("haip-vp://");
        let (before, hint) = url.split_once("&request_uri_method=post&client_metadata=").unwrap();
        assert!(before.ends_with("&request_uri=https%3A%2F%2Fverifier.example.org%2Fr%2F1"));
        assert!(!hint.contains('&') && !hint.contains("jwks") && !hint.contains('{'), "{hint}");
        // This request does not ask for encryption, so the formats are all there is to say.
        assert!(hint.contains("vp_formats_supported") && !hint.contains("encrypted_response"));
        assert!(!short.request_url("haip-vp://").contains("client_metadata"));
        // A pre-registered client: the wallet has its metadata already.
        let registered = RequestOptions { client_id: "verifier.example.org".into(), ..by_reference(true) };
        let url = Transaction::new(query(), registered).unwrap().request_url("haip-vp://");
        assert!(url.ends_with("&request_uri_method=post"), "{url}");
        assert_eq!(Transaction::from_json(&posted.to_json_string()).unwrap(), posted);
        // Signed prefixes need a request URI; redirect_uri cannot have one.
        assert!(Transaction::new(query(), RequestOptions { request_uri: None, ..by_reference(false) }).is_err());
        assert!(Transaction::new(
            query(),
            RequestOptions { request_uri: Some("https://verifier.example.org/r/1".into()), ..options() }
        )
        .is_err());
        assert!(Transaction::new(query(), RequestOptions { request_uri_post: true, ..options() }).is_err());
        let san = |response_uri: &str| RequestOptions {
            client_id: "x509_san_dns:verifier.example.org".into(),
            response_uri: response_uri.into(),
            ..by_reference(false)
        };
        assert!(Transaction::new(query(), san("https://verifier.example.org:8443/cb")).is_ok());
        assert!(Transaction::new(query(), san("https://other.example.org/cb")).is_err());
    }

    #[test]
    fn form_and_json_responses() {
        let form = ResponseInput::Form("vp_token=%7B%22a%22%3A%5B%22x%7Ey%22%5D%7D&state=s+1&other=1".into());
        let parsed = parse_response(&form, 16).unwrap();
        assert_eq!(parsed.vp_token, Some(json!({"a": ["x~y"]})));
        assert_eq!(parsed.state.as_deref(), Some("s 1"));
        let object = ResponseInput::Json(r#"{"vp_token":{"a":["x"]},"state":"s"}"#.into());
        assert_eq!(parse_response(&object, 16).unwrap().vp_token, Some(json!({"a": ["x"]})));
        let text = ResponseInput::Json(r#"{"vp_token":"{\"a\":[\"x\"]}"}"#.into());
        assert_eq!(parse_response(&text, 16).unwrap().vp_token, Some(json!({"a": ["x"]})));
        for bad in ["vp_token=%7B&state=s", "vp_token=%ZZ", "state=a&state=b"] {
            assert!(parse_response(&ResponseInput::Form(bad.into()), 16).is_none(), "{bad}");
        }
        assert!(parse_response(&ResponseInput::Json("[]".into()), 16).is_none());
    }
}
