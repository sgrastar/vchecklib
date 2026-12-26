//! # vchecklib
//!
//! A verifier-only SDK for digital credentials. It parses a credential,
//! checks everything that can be checked, and tells you — check by check —
//! what was established and what was not.
//!
//! `inspect` is the **Universal Inspector**: offline analysis of
//!
//! * IETF SD-JWT VC (`dc+sd-jwt`),
//! * ISO/IEC 18013-5 mdoc (`IssuerSigned`, `DeviceResponse`),
//! * W3C VC 1.1 JWT (`jwt_vc_json`) and W3C VC 2.0 with JOSE (`vc+jwt`),
//! * W3C Data Integrity with the `eddsa-jcs-2022` cryptosuite.
//!
//! ```
//! use vchecklib::{CredentialInput, Verdict, Verifier};
//!
//! let verifier = Verifier::offline();
//! let report = verifier.inspect_blocking(&CredentialInput::text("not a credential"))?;
//! assert_eq!(report.verdict, Verdict::Unsupported);
//! # Ok::<(), vchecklib::VerifierError>(())
//! ```
//!
//! `inspect` never answers "is this acceptable?". It reports
//! [`Verdict::Inspected`] together with ten independent checks.
//!
//! [`Verifier::verify`] does answer it, for a [`Policy`] and the issuers of a
//! [`TrustStore`]: it adds issuer trust, revocation status and a profile, and
//! returns [`Verdict::Accepted`] only when every check the policy requires
//! passed.
//!
//! No network access happens anywhere in this crate, and no async runtime is
//! required. `inspect` and `verify_blocking` never wait for anything. The
//! asynchronous `verify` awaits only the [`ResourceResolver`] you supply, to
//! fetch status lists; without one it completes immediately.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub use vchecklib_core::report;
/// RFC 3339 helpers used by reports.
pub use vchecklib_core::time;
pub use vchecklib_core::{
    enabled_formats, CertificateInfo, Check, CheckId, CheckState, Claim, ClaimIntegrity, CredentialInput, CryptoError,
    CryptoProvider, FormatHint, HashAlgorithm, IssuerInfo, KeySource, KnownKey, KnownKeyError, Limits, NameSource,
    PresentationContext, PresentationContextError, PublicKey, ReasonCode, SignatureAlgorithm, SignatureInfo, Validity,
    Verdict, CORE_VERSION, POLICY_INSPECT_GENERIC, REPORT_SCHEMA_VERSION,
};
pub use vchecklib_core::{Attribute, Policy, Resource, TrustPackError, TrustPackInfo, TrustStore, POLICY_VERSION};
pub use vchecklib_core::{
    DcqlError, DcqlQuery, EncryptionKey, P256KeyPair, PresentedCredential, RequestError, RequestOptions, RequestSigner,
    ResponseInput, ResponseReport, Transaction, DEFAULT_REQUEST_LIFETIME_SECS,
};
#[cfg(feature = "x509")]
pub use vchecklib_core::{TrustAnchor, TrustAnchorError};

/// The result of an inspection. See [`report`] for the field types.
pub type VerificationReport = vchecklib_core::Report;

#[cfg(feature = "crypto-default")]
pub use vchecklib_crypto::RingProvider;

/// Source of the verification time.
pub trait Clock: Send + Sync {
    /// Current time as Unix seconds.
    fn now_unix(&self) -> i64;
}

/// The operating system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(elapsed) => i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX),
            Err(before) => -i64::try_from(before.duration().as_secs()).unwrap_or(i64::MAX),
        }
    }
}

/// A clock frozen at one instant, for reproducible verification and tests.
#[derive(Debug, Clone, Copy)]
pub struct FixedClock(pub i64);

impl Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.0
    }
}

/// Why a resource could not be fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveError(pub String);

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "resource not available: {}", self.0)
    }
}

impl std::error::Error for ResolveError {}

/// The future a [`ResourceResolver`] returns.
pub type ResolveFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, ResolveError>> + Send + 'a>>;

/// Fetches the resources `verify` asks for, such as status lists.
///
/// vchecklib performs no network I/O of its own: implement this with the
/// HTTP client of your application. The URL comes from a credential, which
/// is untrusted input until verified. Fetch `https` URLs only, refuse
/// redirects to other schemes and to private addresses, and limit the
/// response size and the time you wait.
pub trait ResourceResolver: Send + Sync {
    fn fetch<'a>(&'a self, url: &'a str) -> ResolveFuture<'a>;
}

/// Per-call inputs to [`Verifier::verify`].
#[derive(Debug, Clone, Default)]
pub struct VerifyContext {
    /// Skip format detection.
    pub format: Option<FormatHint>,
    /// Session values a presentation must be bound to.
    pub presentation: Option<PresentationContext>,
    /// Resources you already fetched, such as status lists. See
    /// [`Verifier::required_resources`].
    pub resources: Vec<Resource>,
    /// A person compared the disclosed name or portrait with the presenter.
    /// Only consulted by policies that require a human check.
    pub human_check_confirmed: bool,
}

/// What you choose for one OpenID4VP presentation request. Only the
/// response URI is required.
///
/// With a request signer configured ([`VerifierBuilder::request_signer`]),
/// the defaults give the request HAIP wallets expect: the `x509_hash` client
/// identifier, a signed request object served at `request_uri`, and an
/// encrypted response. Without one, the request is unsigned
/// (`redirect_uri:` client identifier) and the response is still encrypted.
#[derive(Debug, Clone, Default)]
pub struct PresentationRequest {
    /// The HTTPS URL the wallet posts its response to.
    pub response_uri: String,
    /// The HTTPS URL where you serve [`Verifier::request_object`]. Required
    /// with a request signer; must be `None` for an unsigned request.
    pub request_uri: Option<String>,
    /// Your Client Identifier with its prefix. `None`: `x509_hash:` and the
    /// hash of the signer's certificate, or without a signer `redirect_uri:`
    /// and the response URI.
    pub client_id: Option<String>,
    /// Whether the wallet must encrypt its response (`direct_post.jwt`).
    /// `None`: yes. The key is made for this request and stored in the
    /// transaction.
    pub encrypt_response: Option<bool>,
    /// Let the wallet fetch the request object with POST and send a
    /// `wallet_nonce` (`request_uri_method=post`).
    pub request_uri_post: bool,
    /// The DCQL query to send. `None`: the query that asks for exactly what
    /// the policy needs, from the issuers of the trust store.
    pub query: Option<DcqlQuery>,
    /// Whether the query made for the policy names the certificate
    /// authorities of the trusted issuers (`trusted_authorities`, type
    /// `aki`), where the trust store registers them by certificate. `None`:
    /// yes. Ignored when `query` is given.
    pub trusted_authorities: Option<bool>,
    /// `None`: 24 random bytes from the operating system.
    pub nonce: Option<String>,
    /// `None`: 24 random bytes from the operating system.
    pub state: Option<String>,
    /// How long the wallet may take to answer. `None`: five minutes.
    pub lifetime_secs: Option<u32>,
}

/// Load a signed trust pack with the default crypto backend.
///
/// `pack_keys` are the keys you accept as pack signers; obtain them through
/// a channel you trust. `minimum_version` refuses a pack older than one you
/// have already used. See [`TrustStore::from_signed_pack`] to use another
/// backend.
#[cfg(feature = "crypto-default")]
pub fn load_trust_pack(
    pack: &[u8],
    pack_keys: &[KnownKey],
    minimum_version: Option<u64>,
) -> Result<TrustStore, TrustPackError> {
    TrustStore::from_signed_pack(pack, pack_keys, minimum_version, &RingProvider)
}

/// Errors that prevent an operation from running at all. Problems *with a
/// credential* — bad signature, expiry, unsupported format — are never
/// errors; they are reported in the [`VerificationReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifierError {
    /// The verifier was configured inconsistently.
    Configuration(String),
}

impl std::fmt::Display for VerifierError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifierError::Configuration(message) => write!(f, "invalid verifier configuration: {message}"),
        }
    }
}

impl std::error::Error for VerifierError {}

/// Configures a [`Verifier`].
#[derive(Default)]
pub struct VerifierBuilder {
    crypto: Option<Arc<dyn CryptoProvider>>,
    clock: Option<Arc<dyn Clock>>,
    known_keys: Vec<KnownKey>,
    #[cfg(feature = "x509")]
    trust_anchors: Vec<TrustAnchor>,
    limits: Limits,
    clock_skew_secs: Option<u32>,
    trust: TrustStore,
    resolver: Option<Arc<dyn ResourceResolver>>,
    request_signer: Option<RequestSigner>,
}

/// Largest accepted clock-skew tolerance.
const MAX_CLOCK_SKEW_SECS: u32 = 3600;

impl VerifierBuilder {
    /// Use a custom cryptographic backend instead of the default one.
    pub fn crypto_provider(mut self, provider: Arc<dyn CryptoProvider>) -> Self {
        self.crypto = Some(provider);
        self
    }

    /// Sign presentation requests with this key and certificate chain
    /// (ECDSA P-256), as HAIP wallets require. See [`PresentationRequest`].
    pub fn request_signer(mut self, signer: RequestSigner) -> Self {
        self.request_signer = Some(signer);
        self
    }

    /// Use a custom time source. Defaults to [`SystemClock`].
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Verify as of a fixed instant (Unix seconds).
    pub fn fixed_time(self, unix_seconds: i64) -> Self {
        self.clock(Arc::new(FixedClock(unix_seconds)))
    }

    /// Add a verification key you already hold for an issuer or holder.
    /// Supplying a key means *you* vouch for it; reports mark it `caller_supplied`.
    pub fn known_key(mut self, key: KnownKey) -> Self {
        self.known_keys.push(key);
        self
    }

    /// Add several known keys, for example a parsed JWK Set.
    pub fn known_keys(mut self, keys: impl IntoIterator<Item = KnownKey>) -> Self {
        self.known_keys.extend(keys);
        self
    }

    /// Add a certificate you trust as the root of embedded certificate
    /// chains (`x5c`, `x5chain`), or as a signer certificate pinned as it is.
    ///
    /// A credential whose chain validates to one of these is reported with
    /// `keySource == trusted_certificate`. Once an anchor is configured, a
    /// chain that reaches none leaves the signature check `unknown`
    /// (`CERTIFICATE_NOT_ANCHORED`). Revocation is not checked.
    #[cfg(feature = "x509")]
    pub fn trust_anchor(mut self, anchor: TrustAnchor) -> Self {
        self.trust_anchors.push(anchor);
        self
    }

    /// Add several trust anchors, for example a parsed PEM bundle.
    #[cfg(feature = "x509")]
    pub fn trust_anchors(mut self, anchors: impl IntoIterator<Item = TrustAnchor>) -> Self {
        self.trust_anchors.extend(anchors);
        self
    }

    /// The issuers `verify` trusts. `inspect` does not use it. Calling this
    /// again adds to the store (see [`TrustStore::merge`]).
    pub fn trust_store(mut self, trust: TrustStore) -> Self {
        self.trust.merge(trust);
        self
    }

    /// Let the asynchronous [`Verifier::verify`] fetch the status lists it
    /// needs. Without a resolver nothing is ever fetched.
    pub fn resolver(mut self, resolver: Arc<dyn ResourceResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Override the resource limits applied to untrusted input.
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Tolerance applied at validity boundaries. Defaults to 60 seconds.
    pub fn clock_skew_secs(mut self, seconds: u32) -> Self {
        self.clock_skew_secs = Some(seconds);
        self
    }

    pub fn build(self) -> Result<Verifier, VerifierError> {
        let crypto = match self.crypto {
            Some(crypto) => crypto,
            None => default_crypto()?,
        };
        let clock_skew_secs = self.clock_skew_secs.unwrap_or(60);
        if clock_skew_secs > MAX_CLOCK_SKEW_SECS {
            return Err(VerifierError::Configuration(format!(
                "clock skew tolerance must not exceed {MAX_CLOCK_SKEW_SECS} seconds"
            )));
        }
        if self.limits.max_input_bytes == 0 || self.limits.max_depth == 0 {
            return Err(VerifierError::Configuration("limits must be greater than zero".to_string()));
        }
        if let Some(signer) = &self.request_signer {
            signer.check(crypto.as_ref()).map_err(|error| VerifierError::Configuration(error.to_string()))?;
        }
        Ok(Verifier {
            request_signer: self.request_signer,
            crypto,
            clock: self.clock.unwrap_or_else(|| Arc::new(SystemClock)),
            known_keys: self.known_keys,
            #[cfg(feature = "x509")]
            trust_anchors: self.trust_anchors,
            limits: self.limits,
            clock_skew_secs,
            trust: Arc::new(self.trust),
            resolver: self.resolver,
        })
    }
}

#[cfg(feature = "crypto-default")]
fn default_crypto() -> Result<Arc<dyn CryptoProvider>, VerifierError> {
    Ok(Arc::new(RingProvider))
}

#[cfg(not(feature = "crypto-default"))]
fn default_crypto() -> Result<Arc<dyn CryptoProvider>, VerifierError> {
    Err(VerifierError::Configuration(
        "no crypto provider: enable the `crypto-default` feature or call `crypto_provider`".to_string(),
    ))
}

/// Entry point of the SDK. Cheap to clone and safe to share across threads.
#[derive(Clone)]
pub struct Verifier {
    crypto: Arc<dyn CryptoProvider>,
    clock: Arc<dyn Clock>,
    known_keys: Vec<KnownKey>,
    #[cfg(feature = "x509")]
    trust_anchors: Vec<TrustAnchor>,
    limits: Limits,
    clock_skew_secs: u32,
    trust: Arc<TrustStore>,
    resolver: Option<Arc<dyn ResourceResolver>>,
    request_signer: Option<RequestSigner>,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verifier")
            .field("known_keys", &self.known_keys.len())
            .field("limits", &self.limits)
            .field("clock_skew_secs", &self.clock_skew_secs)
            .finish_non_exhaustive()
    }
}

impl Verifier {
    /// A verifier that never touches the network, with the default crypto
    /// backend, the system clock and no known keys.
    #[cfg(feature = "crypto-default")]
    pub fn offline() -> Self {
        Verifier::builder().build().expect("the default configuration is valid")
    }

    pub fn builder() -> VerifierBuilder {
        VerifierBuilder::default()
    }

    /// Inspect a credential or presentation.
    ///
    /// The future completes without awaiting I/O, so it works on any executor.
    pub async fn inspect(&self, input: CredentialInput) -> Result<VerificationReport, VerifierError> {
        self.inspect_blocking(&input)
    }

    /// Like [`Verifier::inspect`], restricted to one format family.
    pub async fn inspect_as(
        &self,
        input: CredentialInput,
        format: FormatHint,
    ) -> Result<VerificationReport, VerifierError> {
        self.inspect_blocking_as(&input, Some(format))
    }

    /// Synchronous form of [`Verifier::inspect`].
    pub fn inspect_blocking(&self, input: &CredentialInput) -> Result<VerificationReport, VerifierError> {
        self.inspect_blocking_as(input, None)
    }

    /// Inspect a presentation you requested, checking that the holder proof
    /// is bound to the nonce, audience or session you expect.
    pub async fn inspect_presentation(
        &self,
        input: CredentialInput,
        expected: &PresentationContext,
    ) -> Result<VerificationReport, VerifierError> {
        self.inspect_blocking_with(&input, None, Some(expected))
    }

    /// Synchronous inspection with an optional format restriction.
    pub fn inspect_blocking_as(
        &self,
        input: &CredentialInput,
        format: Option<FormatHint>,
    ) -> Result<VerificationReport, VerifierError> {
        self.inspect_blocking_with(input, format, None)
    }

    /// Synchronous inspection with every per-call option.
    pub fn inspect_blocking_with(
        &self,
        input: &CredentialInput,
        format: Option<FormatHint>,
        presentation: Option<&PresentationContext>,
    ) -> Result<VerificationReport, VerifierError> {
        let mut options = vchecklib_core::InspectOptions::at(self.clock.now_unix());
        options.clock_skew_secs = self.clock_skew_secs;
        options.known_keys = self.known_keys.clone();
        options.limits = self.limits.clone();
        options.format_hint = format;
        options.presentation = presentation.cloned();
        #[cfg(feature = "x509")]
        {
            options.trust_anchors = self.trust_anchors.clone();
        }
        Ok(vchecklib_core::inspect(input, &options, self.crypto.as_ref()))
    }

    /// The trust store `verify` uses.
    pub fn trust_store(&self) -> &TrustStore {
        &self.trust
    }

    fn verify_options(&self, context: &VerifyContext) -> vchecklib_core::VerifyOptions {
        let mut options = vchecklib_core::VerifyOptions::at(self.clock.now_unix());
        options.clock_skew_secs = self.clock_skew_secs;
        options.limits = self.limits.clone();
        options.format_hint = context.format;
        options.presentation = context.presentation.clone();
        options.resources = context.resources.clone();
        options.human_check_confirmed = context.human_check_confirmed;
        options
    }

    /// Decide whether a credential satisfies `policy`, using the issuers of
    /// the trust store. Nothing is fetched: status lists must be in
    /// `context.resources`, or the status check is `unknown` and the verdict
    /// `incomplete`.
    ///
    /// The keys and trust anchors given to the builder for `inspect` play no
    /// part here: only the trust store says whom `verify` trusts.
    pub fn verify_blocking(
        &self,
        input: &CredentialInput,
        policy: &Policy,
        context: &VerifyContext,
    ) -> Result<VerificationReport, VerifierError> {
        let options = self.verify_options(context);
        Ok(vchecklib_core::verify(input, policy, &self.trust, &options, self.crypto.as_ref()))
    }

    /// Start an OpenID4VP transaction: fix the nonce, the state and the
    /// DCQL query of one request. Show the wallet
    /// [`Transaction::request_url`] and store the transaction until the
    /// response arrives.
    pub fn start_presentation(
        &self,
        policy: &Policy,
        request: PresentationRequest,
    ) -> Result<Transaction, RequestError> {
        let now = self.clock.now_unix();
        let query = match request.query {
            Some(query) => query,
            None => vchecklib_core::query_for_policy(
                policy,
                &self.trust,
                now,
                self.clock_skew_secs,
                request.trusted_authorities.unwrap_or(true),
            )?,
        };
        let crypto = self.crypto.as_ref();
        let client_id = match (request.client_id, &self.request_signer) {
            (Some(client_id), _) => client_id,
            (None, Some(signer)) => signer.client_id(crypto),
            (None, None) => format!("redirect_uri:{}", request.response_uri),
        };
        if let Some(signer) = &self.request_signer {
            if request.request_uri.is_none() && !client_id.starts_with("redirect_uri:") {
                return Err(RequestError::new(
                    "a signed request is fetched by the wallet: set request_uri to the URL where you serve \
                     Verifier::request_object",
                ));
            }
            // Fail now rather than when the wallet asks for the request object.
            signer.matches(&client_id, crypto)?;
        } else if request.request_uri.is_some() {
            return Err(RequestError::new("a request URI needs a request signer: see VerifierBuilder::request_signer"));
        }
        let encryption = match request.encrypt_response {
            Some(false) => None,
            _ => Some(EncryptionKey::generate(crypto)?),
        };
        let options = RequestOptions {
            client_id,
            response_uri: request.response_uri,
            nonce: random_unless(request.nonce)?,
            state: Some(random_unless(request.state)?),
            now,
            lifetime_secs: request.lifetime_secs.unwrap_or(vchecklib_core::DEFAULT_REQUEST_LIFETIME_SECS),
            request_uri: request.request_uri,
            request_uri_post: request.request_uri_post,
            encryption,
        };
        Transaction::new(query, options)
    }

    /// The signed request object of `transaction`: serve it at the request
    /// URI with the media type `application/oauth-authz-req+jwt`.
    ///
    /// `wallet_post_body` is the form body of the wallet's POST when the
    /// transaction uses `request_uri_post`; its `wallet_nonce` is signed
    /// into the request. Pass `None` for a GET.
    pub fn request_object(
        &self,
        transaction: &Transaction,
        wallet_post_body: Option<&str>,
    ) -> Result<String, RequestError> {
        let signer = self
            .request_signer
            .as_ref()
            .ok_or_else(|| RequestError::new("no request signer is configured: see VerifierBuilder::request_signer"))?;
        // No clock skew here: the object carries `exp`, and one that is
        // already expired when it is made would only be refused.
        if self.clock.now_unix() >= transaction.expires_at() {
            return Err(RequestError::new("the transaction has expired"));
        }
        let wallet_nonce = match wallet_post_body {
            Some(body) if body.len() > self.limits.max_input_bytes => {
                return Err(RequestError::new("the POST to the request URI is larger than the input limit"));
            }
            Some(body) => form_value(body, "wallet_nonce")?,
            None => None,
        };
        transaction.request_object(signer, wallet_nonce.as_deref(), self.crypto.as_ref())
    }

    /// Decide whether `response` answers `transaction` and satisfies
    /// `policy`. The transaction is used up: store it again afterwards, so
    /// that the same response is rejected when it arrives a second time.
    /// `context.presentation` and `context.format` are ignored.
    pub fn verify_response_blocking(
        &self,
        transaction: &mut Transaction,
        response: &ResponseInput,
        policy: &Policy,
        context: &VerifyContext,
    ) -> Result<ResponseReport, VerifierError> {
        let options = self.verify_options(context);
        Ok(vchecklib_core::verify_response(transaction, response, policy, &self.trust, &options, self.crypto.as_ref()))
    }

    /// URLs of the status lists [`Verifier::verify_response_blocking`] needs
    /// that are not in `context.resources` yet. Does not use up the transaction.
    pub fn response_required_resources(
        &self,
        transaction: &Transaction,
        response: &ResponseInput,
        context: &VerifyContext,
    ) -> Vec<String> {
        let options = self.verify_options(context);
        vchecklib_core::response_required_resources(transaction, response, &self.trust, &options, self.crypto.as_ref())
    }

    /// Like [`Verifier::verify_response_blocking`], and with a
    /// [`ResourceResolver`] configured, fetches missing status lists first.
    pub async fn verify_response(
        &self,
        transaction: &mut Transaction,
        response: ResponseInput,
        policy: &Policy,
        context: VerifyContext,
    ) -> Result<ResponseReport, VerifierError> {
        let mut context = context;
        if let Some(resolver) = &self.resolver {
            for url in self.response_required_resources(transaction, &response, &context) {
                if let Ok(bytes) = resolver.fetch(&url).await {
                    context.resources.push(Resource { url, bytes, fetched_at: self.clock.now_unix() });
                }
            }
        }
        self.verify_response_blocking(transaction, &response, policy, &context)
    }

    /// URLs `verify` needs for `input` that are not in `context.resources`
    /// yet. Fetch them and call [`Verifier::verify_blocking`].
    pub fn required_resources(&self, input: &CredentialInput, context: &VerifyContext) -> Vec<String> {
        vchecklib_core::required_resources(input, &self.trust, &self.verify_options(context), self.crypto.as_ref())
    }

    /// Like [`Verifier::verify_blocking`], and with a [`ResourceResolver`]
    /// configured, fetches the status lists that are missing first. A list
    /// that cannot be fetched leaves the status check `unknown`.
    ///
    /// Without a resolver the future completes without awaiting anything.
    pub async fn verify(
        &self,
        input: CredentialInput,
        policy: &Policy,
        context: VerifyContext,
    ) -> Result<VerificationReport, VerifierError> {
        let mut context = context;
        if let Some(resolver) = &self.resolver {
            for url in self.required_resources(&input, &context) {
                if let Ok(bytes) = resolver.fetch(&url).await {
                    context.resources.push(Resource { url, bytes, fetched_at: self.clock.now_unix() });
                }
            }
        }
        self.verify_blocking(&input, policy, &context)
    }
}

/// The given token, or a fresh random one.
fn random_unless(given: Option<String>) -> Result<String, RequestError> {
    match given {
        Some(token) => Ok(token),
        #[cfg(feature = "crypto-default")]
        None => vchecklib_crypto::random_token(24)
            .ok_or_else(|| RequestError::new("the system random number generator failed")),
        #[cfg(not(feature = "crypto-default"))]
        None => Err(RequestError::new("without the default crypto backend, supply the nonce and the state")),
    }
}

/// One parameter of an `application/x-www-form-urlencoded` body. `Err` for
/// a body that is not one, or that names the parameter twice.
fn form_value(body: &str, name: &str) -> Result<Option<String>, RequestError> {
    let malformed = || RequestError::new("the body of the POST to the request URI is not form-encoded");
    let mut found = None;
    for pair in body.trim().split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(key).ok_or_else(malformed)? != name {
            continue;
        }
        if found.is_some() {
            return Err(RequestError::new(format!("the POST to the request URI has more than one {name}")));
        }
        found = Some(percent_decode(value).ok_or_else(malformed)?);
    }
    Ok(found)
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = bytes.get(i + 1..i + 3)?;
                if !hex.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                out.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
                i += 2;
            }
            other => out.push(other),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}
