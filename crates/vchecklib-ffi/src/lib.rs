//! The FFI contract shared by the Swift and Kotlin SDKs.
//!
//! This crate contains no verification logic. It converts between the public
//! `vchecklib` facade and types that cross the UniFFI boundary. Closed sets
//! (verdict, check state, reason code, ...) cross as their stable string
//! names, exactly as they appear in the JSON report, so every binding agrees
//! on one vocabulary and a newer core never breaks an older binding's decoder.

use std::sync::Arc;
use vchecklib::{
    CredentialInput, DcqlQuery, FormatHint, KnownKey, Limits, Policy, PresentationContext, PresentationRequest,
    RequestSigner, Resource, ResponseInput, ResponseReport, Transaction, TrustAnchor, TrustStore, VerificationReport,
    Verifier, VerifyContext,
};

uniffi::setup_scaffolding!();

/// Failures that are not about a credential. A credential that is malformed,
/// expired or badly signed is described by the report, never by an error.
#[derive(Debug, uniffi::Error)]
pub enum FfiError {
    Configuration {
        reason: String,
    },
    InvalidKey {
        reason: String,
    },
    InvalidTrustAnchor {
        reason: String,
    },
    InvalidPresentationContext {
        reason: String,
    },
    InvalidTrustPack {
        reason: String,
    },
    InvalidPolicy {
        reason: String,
    },
    /// A presentation request cannot be made, or a stored transaction cannot be read.
    InvalidRequest {
        reason: String,
    },
}

impl std::fmt::Display for FfiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FfiError::Configuration { reason }
            | FfiError::InvalidKey { reason }
            | FfiError::InvalidTrustAnchor { reason }
            | FfiError::InvalidPresentationContext { reason }
            | FfiError::InvalidTrustPack { reason }
            | FfiError::InvalidPolicy { reason }
            | FfiError::InvalidRequest { reason } => f.write_str(reason),
        }
    }
}

impl std::error::Error for FfiError {}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiInput {
    Text { text: String },
    Bytes { bytes: Vec<u8> },
}

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum FfiFormatHint {
    SdJwt,
    Jwt,
    W3cJson,
    Mdoc,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiLimits {
    pub max_input_bytes: u64,
    pub max_depth: u32,
    pub max_disclosures: u32,
    pub max_cbor_items: u32,
    pub max_certificates: u32,
    pub max_embedded_credentials: u32,
    pub max_status_list_bytes: u64,
}

/// A public JWK or JWK Set the caller vouches for.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiKnownKey {
    pub json: String,
    /// When set, the keys apply only to credentials naming this issuer.
    pub issuer: Option<String>,
}

/// Session values the caller expects a presentation to be bound to.
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct FfiPresentationContext {
    #[uniffi(default = None)]
    pub nonce: Option<String>,
    #[uniffi(default = None)]
    pub audience: Option<String>,
    #[uniffi(default = None)]
    pub max_age_secs: Option<u32>,
    /// CBOR-encoded ISO 18013-5 SessionTranscript.
    #[uniffi(default = None)]
    pub session_transcript: Option<Vec<u8>>,
}

/// A signed trust pack and the keys of the signers the caller accepts.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTrustPack {
    /// The pack: a compact JWS.
    pub pack: Vec<u8>,
    /// Public JWKs or JWK Sets of the accepted pack signers.
    pub signer_keys: Vec<String>,
    /// Refuse a pack older than this version (rollback protection).
    #[uniffi(default = None)]
    pub minimum_version: Option<u64>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTrustPackInfo {
    pub pack_id: String,
    pub version: u64,
    pub issued_at: i64,
    pub expires_at: Option<i64>,
    pub source: Option<String>,
    pub signer_fingerprint: Option<String>,
}

/// What `verify` requires. `id` is one of the built-in policy identifiers.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPolicy {
    /// `student.eligibility`, `student.institution` or `student.person`.
    pub id: String,
    /// Required by, and only valid with, `student.institution`.
    #[uniffi(default = None)]
    pub institution: Option<String>,
    #[uniffi(default = false)]
    pub allow_static_credential: bool,
    #[uniffi(default = None)]
    pub status_max_age_secs: Option<u32>,
}

/// A resource the host fetched, such as a status list.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiResource {
    pub url: String,
    pub bytes: Vec<u8>,
    /// When it was fetched, as Unix seconds.
    pub fetched_at: i64,
}

#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct FfiVerifyContext {
    #[uniffi(default = None)]
    pub presentation: Option<FfiPresentationContext>,
    #[uniffi(default = [])]
    pub resources: Vec<FfiResource>,
    #[uniffi(default = false)]
    pub human_check_confirmed: bool,
}

/// What the verifier chooses for one OpenID4VP presentation request.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPresentationRequest {
    /// The HTTPS URL the wallet posts its response to.
    pub response_uri: String,
    /// The HTTPS URL where the host serves the signed request object.
    /// Required with a request signer, absent without one.
    #[uniffi(default = None)]
    pub request_uri: Option<String>,
    /// The Client Identifier with its prefix. `None`: `x509_hash:` and the
    /// hash of the signer's certificate, or without a signer `redirect_uri:`
    /// and the response URI.
    #[uniffi(default = None)]
    pub client_id: Option<String>,
    /// Whether the wallet must encrypt its response. `None`: yes.
    #[uniffi(default = None)]
    pub encrypt_response: Option<bool>,
    /// Let the wallet POST to the request URI and send a `wallet_nonce`.
    #[uniffi(default = false)]
    pub request_uri_post: bool,
    /// DCQL query as JSON text. `None`: what the policy needs, from the
    /// issuers of the trust packs.
    #[uniffi(default = None)]
    pub dcql_query: Option<String>,
    /// Whether the default query names the certificate authorities of the
    /// trusted issuers (`trusted_authorities`). `None`: yes.
    #[uniffi(default = None)]
    pub trusted_authorities: Option<bool>,
    /// `None`: 24 random bytes.
    #[uniffi(default = None)]
    pub nonce: Option<String>,
    /// `None`: 24 random bytes.
    #[uniffi(default = None)]
    pub state: Option<String>,
    /// `None`: five minutes.
    #[uniffi(default = None)]
    pub lifetime_secs: Option<u32>,
}

/// A started OpenID4VP transaction. `json` is what the host stores and hands
/// back to `verify_response`; the other members are read from it.
#[derive(Clone, uniffi::Record)]
pub struct FfiTransaction {
    pub json: String,
    pub client_id: String,
    pub response_uri: String,
    pub nonce: String,
    pub state: Option<String>,
    pub dcql_query: String,
    pub expires_at: i64,
    pub used: bool,
    /// The parameters of the authorization request, as a JSON object.
    pub request_parameters: String,
    /// Where the signed request object is served, if the request is signed.
    pub request_uri: Option<String>,
    /// Whether the wallet is asked to encrypt its response. The key that
    /// decrypts it is inside `json`.
    pub response_encrypted: bool,
    /// The `kid` of the response encryption key, as a wallet sends it.
    pub response_key_id: Option<String>,
}

/// `json` holds the nonce and the key that decrypts the response.
impl std::fmt::Debug for FfiTransaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiTransaction")
            .field("client_id", &self.client_id)
            .field("expires_at", &self.expires_at)
            .field("used", &self.used)
            .finish_non_exhaustive()
    }
}

/// The key and certificate chain that sign presentation requests.
#[derive(Clone, uniffi::Record)]
pub struct FfiRequestSigner {
    /// PKCS#8 ECDSA P-256 private key, PEM.
    pub private_key_pem: String,
    /// Certificate chain, PEM, leaf first, without the trust anchor.
    pub certificate_chain_pem: String,
}

impl std::fmt::Debug for FfiRequestSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FfiRequestSigner { private_key_pem: <redacted>, .. }")
    }
}

/// What the wallet posted to the response URI.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiResponseInput {
    /// The body of the POST, form-encoded.
    Form { body: String },
    /// The same parameters as a JSON object.
    Json { text: String },
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPresentedCredential {
    pub query_id: String,
    pub index: u32,
    pub query_state: String,
    pub query_code: String,
    pub query_detail: Option<String>,
    pub report: FfiReport,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiResponseReport {
    pub schema_version: u32,
    pub verdict: String,
    pub code: String,
    pub detail: Option<String>,
    pub policy_id: String,
    pub policy_version: u32,
    pub credentials: Vec<FfiPresentedCredential>,
    pub verified_at: i64,
    pub core_version: String,
    pub json: String,
}

/// The report of a response, and the transaction as it must be stored now.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiResponseOutcome {
    pub report: FfiResponseReport,
    pub transaction: FfiTransaction,
}

#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct FfiVerifierConfig {
    #[uniffi(default = [])]
    pub known_keys: Vec<FfiKnownKey>,
    /// Trusted certificates, each DER or PEM (a PEM entry may hold several).
    #[uniffi(default = [])]
    pub trust_anchors: Vec<Vec<u8>>,
    /// Verify as of this instant (Unix seconds) instead of the system clock.
    #[uniffi(default = None)]
    pub fixed_time: Option<i64>,
    #[uniffi(default = None)]
    pub clock_skew_secs: Option<u32>,
    #[uniffi(default = None)]
    pub limits: Option<FfiLimits>,
    /// Signed trust packs: the issuers `verify` trusts.
    #[uniffi(default = [])]
    pub trust_packs: Vec<FfiTrustPack>,
    /// Unsigned trust data the application registered itself (the JSON of a
    /// pack payload).
    #[uniffi(default = [])]
    pub local_trust: Vec<String>,
    /// Sign presentation requests (OpenID4VP) with this key.
    #[uniffi(default = None)]
    pub request_signer: Option<FfiRequestSigner>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCheck {
    pub id: String,
    pub state: String,
    pub code: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiClaim {
    pub id: String,
    /// The claim value as JSON text.
    pub value_json: String,
    pub disclosed: bool,
    pub selectively_disclosed: bool,
    pub integrity: String,
}

/// A profile attribute read from a verified, disclosed claim.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAttribute {
    pub id: String,
    /// The value as JSON text.
    pub value_json: String,
    /// Identifier of the claim the value comes from.
    pub claim: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiIssuer {
    pub id: Option<String>,
    pub display_name: Option<String>,
    pub name_source: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCertificate {
    pub subject: String,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    pub serial_hex: String,
    pub chain_validated: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiSignature {
    pub algorithm: Option<String>,
    pub key_source: Option<String>,
    pub key_id: Option<String>,
    pub certificate: Option<FfiCertificate>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiValidity {
    pub issued_at: Option<i64>,
    pub not_before: Option<i64>,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiReport {
    pub schema_version: u32,
    pub verdict: String,
    pub format: Option<String>,
    pub format_profile: Option<String>,
    pub policy_id: String,
    pub policy_version: u32,
    pub issuer: Option<FfiIssuer>,
    pub credential_types: Vec<String>,
    pub signature: FfiSignature,
    pub validity: FfiValidity,
    pub checks: Vec<FfiCheck>,
    pub claims: Vec<FfiClaim>,
    pub attributes: Vec<FfiAttribute>,
    pub embedded: Vec<FfiReport>,
    pub verified_at: i64,
    pub core_version: String,
    /// The same report as schema-versioned JSON, for logging and for the
    /// React Native bridge.
    pub json: String,
}

impl From<&VerificationReport> for FfiReport {
    fn from(report: &VerificationReport) -> Self {
        FfiReport {
            schema_version: report.schema_version,
            verdict: report.verdict.as_str().to_string(),
            format: report.format.clone(),
            format_profile: report.format_profile.clone(),
            policy_id: report.policy_id.clone(),
            policy_version: report.policy_version,
            issuer: report.issuer.as_ref().map(|issuer| FfiIssuer {
                id: issuer.id.clone(),
                display_name: issuer.display_name.clone(),
                name_source: issuer.name_source.as_str().to_string(),
            }),
            credential_types: report.credential_types.clone(),
            signature: FfiSignature {
                algorithm: report.signature.algorithm.clone(),
                key_source: report.signature.key_source.map(|source| source.as_str().to_string()),
                key_id: report.signature.key_id.clone(),
                certificate: report.signature.certificate.as_ref().map(|certificate| FfiCertificate {
                    subject: certificate.subject.clone(),
                    issuer: certificate.issuer.clone(),
                    not_before: certificate.not_before,
                    not_after: certificate.not_after,
                    serial_hex: certificate.serial_hex.clone(),
                    chain_validated: certificate.chain_validated,
                }),
            },
            validity: FfiValidity {
                issued_at: report.validity.issued_at,
                not_before: report.validity.not_before,
                expires_at: report.validity.expires_at,
            },
            checks: report
                .checks
                .iter()
                .map(|check| FfiCheck {
                    id: check.id.as_str().to_string(),
                    state: check.state.as_str().to_string(),
                    code: check.code.as_str().to_string(),
                    detail: check.detail.clone(),
                })
                .collect(),
            claims: report
                .claims
                .iter()
                .map(|claim| FfiClaim {
                    id: claim.id.clone(),
                    value_json: claim.value.to_string(),
                    disclosed: claim.disclosed,
                    selectively_disclosed: claim.selectively_disclosed,
                    integrity: claim.integrity.as_str().to_string(),
                })
                .collect(),
            attributes: report
                .attributes
                .iter()
                .map(|attribute| FfiAttribute {
                    id: attribute.id.clone(),
                    value_json: attribute.value.to_string(),
                    claim: attribute.claim.clone(),
                })
                .collect(),
            embedded: report.embedded.iter().map(FfiReport::from).collect(),
            verified_at: report.verified_at,
            core_version: report.core_version.clone(),
            json: report.to_json_string(),
        }
    }
}

fn to_usize(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

fn presentation_context(ffi: FfiPresentationContext) -> Result<PresentationContext, FfiError> {
    let mut context = PresentationContext::new();
    if let Some(nonce) = ffi.nonce {
        context = context.nonce(nonce);
    }
    if let Some(audience) = ffi.audience {
        context = context.audience(audience);
    }
    if let Some(max_age) = ffi.max_age_secs {
        context = context.max_age_secs(max_age);
    }
    if let Some(transcript) = ffi.session_transcript {
        context = context
            .session_transcript_cbor(&transcript)
            .map_err(|error| FfiError::InvalidPresentationContext { reason: error.to_string() })?;
    }
    Ok(context)
}

fn credential_input(input: FfiInput) -> CredentialInput {
    match input {
        FfiInput::Text { text } => CredentialInput::Text(text),
        FfiInput::Bytes { bytes } => CredentialInput::Bytes(bytes),
    }
}

fn format_hint(hint: FfiFormatHint) -> FormatHint {
    match hint {
        FfiFormatHint::SdJwt => FormatHint::SdJwt,
        FfiFormatHint::Jwt => FormatHint::Jwt,
        FfiFormatHint::W3cJson => FormatHint::W3cJson,
        FfiFormatHint::Mdoc => FormatHint::Mdoc,
    }
}

fn policy(ffi: FfiPolicy) -> Result<Policy, FfiError> {
    let invalid = |reason: String| FfiError::InvalidPolicy { reason };
    let mut policy = match (ffi.id.as_str(), ffi.institution) {
        ("student.eligibility", None) => Policy::student_eligibility(),
        ("student.person", None) => Policy::student_person(),
        ("student.institution", Some(institution)) => Policy::student_institution(institution),
        ("student.institution", None) => return Err(invalid("student.institution needs an institution".to_string())),
        ("student.eligibility" | "student.person", Some(_)) => {
            return Err(invalid("an institution only applies to student.institution".to_string()))
        }
        (other, _) => return Err(invalid(format!("unknown policy \"{other}\""))),
    };
    if ffi.allow_static_credential {
        policy = policy.allow_static_credential();
    }
    if let Some(seconds) = ffi.status_max_age_secs {
        policy = policy.status_max_age_secs(seconds);
    }
    Ok(policy)
}

fn verify_context(format: Option<FfiFormatHint>, ffi: FfiVerifyContext) -> Result<VerifyContext, FfiError> {
    Ok(VerifyContext {
        format: format.map(format_hint),
        presentation: ffi.presentation.map(presentation_context).transpose()?,
        resources: ffi
            .resources
            .into_iter()
            .map(|resource| Resource { url: resource.url, bytes: resource.bytes, fetched_at: resource.fetched_at })
            .collect(),
        human_check_confirmed: ffi.human_check_confirmed,
    })
}

fn invalid_request(error: impl std::fmt::Display) -> FfiError {
    FfiError::InvalidRequest { reason: error.to_string() }
}

fn transaction_record(transaction: &Transaction) -> FfiTransaction {
    FfiTransaction {
        json: transaction.to_json_string(),
        client_id: transaction.client_id().to_string(),
        response_uri: transaction.response_uri().to_string(),
        nonce: transaction.nonce().to_string(),
        state: transaction.state().map(str::to_string),
        dcql_query: transaction.query().to_json_string(),
        expires_at: transaction.expires_at(),
        used: transaction.is_used(),
        request_parameters: transaction.request_parameters_json(),
        request_uri: transaction.request_uri().map(str::to_string),
        response_encrypted: transaction.is_response_encrypted(),
        response_key_id: transaction.response_key_id().map(str::to_string),
    }
}

fn response_input(input: FfiResponseInput) -> ResponseInput {
    match input {
        FfiResponseInput::Form { body } => ResponseInput::Form(body),
        FfiResponseInput::Json { text } => ResponseInput::Json(text),
    }
}

impl From<&ResponseReport> for FfiResponseReport {
    fn from(report: &ResponseReport) -> Self {
        FfiResponseReport {
            schema_version: report.schema_version,
            verdict: report.verdict.as_str().to_string(),
            code: report.code.as_str().to_string(),
            detail: report.detail.clone(),
            policy_id: report.policy_id.clone(),
            policy_version: report.policy_version,
            credentials: report
                .credentials
                .iter()
                .map(|credential| FfiPresentedCredential {
                    query_id: credential.query_id.clone(),
                    index: u32::try_from(credential.index).unwrap_or(u32::MAX),
                    query_state: credential.query_state.as_str().to_string(),
                    query_code: credential.query_code.as_str().to_string(),
                    query_detail: credential.query_detail.clone(),
                    report: FfiReport::from(&credential.report),
                })
                .collect(),
            verified_at: report.verified_at,
            core_version: report.core_version.clone(),
            json: report.to_json_string(),
        }
    }
}

fn trust_store(config: &FfiVerifierConfig) -> Result<TrustStore, FfiError> {
    let mut store = TrustStore::new();
    for (index, pack) in config.trust_packs.iter().enumerate() {
        let invalid = |error: String| FfiError::InvalidTrustPack { reason: format!("trust pack {index}: {error}") };
        let mut keys = Vec::new();
        for json in &pack.signer_keys {
            keys.extend(KnownKey::from_jwk_or_set_json(json).map_err(|error| invalid(format!("signer key: {error}")))?);
        }
        let loaded = vchecklib::load_trust_pack(&pack.pack, &keys, pack.minimum_version)
            .map_err(|error| invalid(error.to_string()))?;
        store.merge(loaded);
    }
    for (index, json) in config.local_trust.iter().enumerate() {
        let loaded = TrustStore::from_local_json(json)
            .map_err(|error| FfiError::InvalidTrustPack { reason: format!("local trust {index}: {error}") })?;
        store.merge(loaded);
    }
    Ok(store)
}

#[derive(uniffi::Object)]
pub struct FfiVerifier {
    inner: Verifier,
}

#[uniffi::export]
impl FfiVerifier {
    #[uniffi::constructor]
    pub fn new(config: FfiVerifierConfig) -> Result<Arc<Self>, FfiError> {
        let mut builder = Verifier::builder().trust_store(trust_store(&config)?);
        for (index, known) in config.known_keys.iter().enumerate() {
            let keys = KnownKey::from_jwk_or_set_json(&known.json)
                .map_err(|error| FfiError::InvalidKey { reason: format!("known key {index}: {error}") })?;
            builder = builder.known_keys(keys.into_iter().map(|key| match &known.issuer {
                Some(issuer) => key.for_issuer(issuer.clone()),
                None => key,
            }));
        }
        for (index, bytes) in config.trust_anchors.iter().enumerate() {
            let anchors = TrustAnchor::from_pem_or_der(bytes)
                .map_err(|error| FfiError::InvalidTrustAnchor { reason: format!("trust anchor {index}: {error}") })?;
            builder = builder.trust_anchors(anchors);
        }
        if let Some(now) = config.fixed_time {
            builder = builder.fixed_time(now);
        }
        if let Some(skew) = config.clock_skew_secs {
            builder = builder.clock_skew_secs(skew);
        }
        if let Some(limits) = config.limits {
            builder = builder.limits(Limits {
                max_input_bytes: to_usize(limits.max_input_bytes),
                max_depth: to_usize(limits.max_depth.into()),
                max_disclosures: to_usize(limits.max_disclosures.into()),
                max_cbor_items: to_usize(limits.max_cbor_items.into()),
                max_certificates: to_usize(limits.max_certificates.into()),
                max_embedded_credentials: to_usize(limits.max_embedded_credentials.into()),
                max_status_list_bytes: to_usize(limits.max_status_list_bytes),
            });
        }
        if let Some(signer) = &config.request_signer {
            let signer = RequestSigner::from_pem(&signer.private_key_pem, &signer.certificate_chain_pem)
                .map_err(|error| FfiError::Configuration { reason: format!("request signer: {error}") })?;
            builder = builder.request_signer(signer);
        }
        let inner = builder.build().map_err(|error| FfiError::Configuration { reason: error.to_string() })?;
        Ok(Arc::new(FfiVerifier { inner }))
    }

    /// Inspect a credential. Synchronous and CPU-bound; the language SDKs
    /// call it off the main thread and expose it as `async`.
    pub fn inspect(
        &self,
        input: FfiInput,
        format: Option<FfiFormatHint>,
        presentation: Option<FfiPresentationContext>,
    ) -> Result<FfiReport, FfiError> {
        let presentation = presentation.map(presentation_context).transpose()?;
        let report = self
            .inner
            .inspect_blocking_with(&credential_input(input), format.map(format_hint), presentation.as_ref())
            .map_err(|error| FfiError::Configuration { reason: error.to_string() })?;
        Ok(FfiReport::from(&report))
    }

    /// Decide whether a credential satisfies a policy, using the trust packs
    /// of this verifier. Nothing is fetched: status lists come in `context`.
    pub fn verify(
        &self,
        input: FfiInput,
        format: Option<FfiFormatHint>,
        policy: FfiPolicy,
        context: FfiVerifyContext,
    ) -> Result<FfiReport, FfiError> {
        let report = self
            .inner
            .verify_blocking(&credential_input(input), &self::policy(policy)?, &verify_context(format, context)?)
            .map_err(|error| FfiError::Configuration { reason: error.to_string() })?;
        Ok(FfiReport::from(&report))
    }

    /// URLs `verify` needs for this input that `context` does not hold yet.
    pub fn required_resources(
        &self,
        input: FfiInput,
        format: Option<FfiFormatHint>,
        context: FfiVerifyContext,
    ) -> Result<Vec<String>, FfiError> {
        Ok(self.inner.required_resources(&credential_input(input), &verify_context(format, context)?))
    }

    /// Start an OpenID4VP transaction for `policy`. Store `json` of the
    /// result until the response arrives.
    pub fn start_presentation(
        &self,
        policy: FfiPolicy,
        request: FfiPresentationRequest,
    ) -> Result<FfiTransaction, FfiError> {
        let query = request.dcql_query.map(|text| DcqlQuery::parse(&text)).transpose().map_err(invalid_request)?;
        let transaction = self
            .inner
            .start_presentation(
                &self::policy(policy)?,
                PresentationRequest {
                    response_uri: request.response_uri,
                    request_uri: request.request_uri,
                    client_id: request.client_id,
                    encrypt_response: request.encrypt_response,
                    request_uri_post: request.request_uri_post,
                    query,
                    trusted_authorities: request.trusted_authorities,
                    nonce: request.nonce,
                    state: request.state,
                    lifetime_secs: request.lifetime_secs,
                },
            )
            .map_err(invalid_request)?;
        Ok(transaction_record(&transaction))
    }

    /// The signed request object of a stored transaction, to be served at
    /// its request URI as `application/oauth-authz-req+jwt`.
    /// `wallet_post_body` is the form body when the wallet fetched it with POST.
    pub fn request_object(
        &self,
        transaction_json: String,
        wallet_post_body: Option<String>,
    ) -> Result<String, FfiError> {
        let transaction = Transaction::from_json(&transaction_json).map_err(invalid_request)?;
        self.inner.request_object(&transaction, wallet_post_body.as_deref()).map_err(invalid_request)
    }

    /// Decide whether `response` answers the stored transaction and satisfies
    /// `policy`. Store the returned transaction in place of the old one: it
    /// is used up, and the same response is rejected a second time.
    /// `context.presentation` is ignored.
    pub fn verify_response(
        &self,
        transaction: String,
        response: FfiResponseInput,
        policy: FfiPolicy,
        context: FfiVerifyContext,
    ) -> Result<FfiResponseOutcome, FfiError> {
        let mut transaction = Transaction::from_json(&transaction).map_err(invalid_request)?;
        let context = verify_context(None, FfiVerifyContext { presentation: None, ..context })?;
        let report = self
            .inner
            .verify_response_blocking(&mut transaction, &response_input(response), &self::policy(policy)?, &context)
            .map_err(|error| FfiError::Configuration { reason: error.to_string() })?;
        Ok(FfiResponseOutcome {
            report: FfiResponseReport::from(&report),
            transaction: transaction_record(&transaction),
        })
    }

    /// URLs of the status lists `verify_response` needs that `context` does
    /// not hold yet. Does not use up the transaction.
    pub fn response_required_resources(
        &self,
        transaction: String,
        response: FfiResponseInput,
        context: FfiVerifyContext,
    ) -> Result<Vec<String>, FfiError> {
        let transaction = Transaction::from_json(&transaction).map_err(invalid_request)?;
        let context = verify_context(None, FfiVerifyContext { presentation: None, ..context })?;
        Ok(self.inner.response_required_resources(&transaction, &response_input(response), &context))
    }

    /// The trust packs this verifier loaded.
    pub fn trust_packs(&self) -> Vec<FfiTrustPackInfo> {
        let packs = self.inner.trust_store().packs();
        packs
            .into_iter()
            .map(|info| FfiTrustPackInfo {
                pack_id: info.pack_id.clone(),
                version: info.version,
                issued_at: info.issued_at,
                expires_at: info.expires_at,
                source: info.source.clone(),
                signer_fingerprint: info.signer_fingerprint.clone(),
            })
            .collect()
    }
}

/// Read a stored transaction.
#[uniffi::export]
pub fn read_transaction(json: String) -> Result<FfiTransaction, FfiError> {
    Transaction::from_json(&json).map(|transaction| transaction_record(&transaction)).map_err(invalid_request)
}

/// The request of a stored transaction as a URL that starts with `endpoint`.
/// With a request URI in the transaction, the URL only points there, and
/// says which formats are taken if the wallet may fetch it with POST.
#[uniffi::export]
pub fn request_url(transaction: String, endpoint: String) -> Result<String, FfiError> {
    let transaction = Transaction::from_json(&transaction).map_err(invalid_request)?;
    Ok(transaction.request_url(&endpoint))
}

/// Version of the verification core inside this binary.
#[uniffi::export]
pub fn core_version() -> String {
    vchecklib::CORE_VERSION.to_string()
}

/// Version of the report schema produced by this binary.
#[uniffi::export]
pub fn report_schema_version() -> u32 {
    vchecklib::REPORT_SCHEMA_VERSION
}

/// Format families compiled into this binary.
#[uniffi::export]
pub fn enabled_formats() -> Vec<String> {
    vchecklib::enabled_formats().iter().map(|name| name.to_string()).collect()
}

/// Default resource limits, so bindings never hard-code them.
#[uniffi::export]
pub fn default_limits() -> FfiLimits {
    let limits = Limits::default();
    let narrow = |value: usize| u32::try_from(value).unwrap_or(u32::MAX);
    FfiLimits {
        max_input_bytes: limits.max_input_bytes as u64,
        max_depth: narrow(limits.max_depth),
        max_disclosures: narrow(limits.max_disclosures),
        max_cbor_items: narrow(limits.max_cbor_items),
        max_certificates: narrow(limits.max_certificates),
        max_embedded_credentials: narrow(limits.max_embedded_credentials),
        max_status_list_bytes: limits.max_status_list_bytes as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_report_matches_json_report() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-vectors/");
        let config = FfiVerifierConfig { fixed_time: Some(1_798_243_200), ..Default::default() };
        let verifier = FfiVerifier::new(config).unwrap();
        let text = std::fs::read_to_string(format!("{root}fixtures/student-id-x5c.sdjwt")).unwrap();
        let report = verifier.inspect(FfiInput::Text { text }, None, None).unwrap();
        let json: serde_json::Value = serde_json::from_str(&report.json).unwrap();
        assert_eq!(report.verdict, "inspected");
        assert_eq!(json["verdict"], "inspected");
        assert_eq!(report.checks.len(), 10);
        for (check, expected) in report.checks.iter().zip(json["checks"].as_array().unwrap()) {
            assert_eq!(expected["id"], check.id.as_str());
            assert_eq!(expected["state"], check.state.as_str());
            assert_eq!(expected["code"], check.code.as_str());
        }
        assert_eq!(report.claims.len(), json["claims"].as_array().unwrap().len());
        assert_eq!(report.signature.key_source.as_deref(), Some("embedded_certificate"));
    }

    #[test]
    fn configuration_errors_are_errors_not_reports() {
        let bad_key = FfiVerifierConfig {
            known_keys: vec![FfiKnownKey { json: "{}".to_string(), issuer: None }],
            ..Default::default()
        };
        assert!(matches!(FfiVerifier::new(bad_key), Err(FfiError::InvalidKey { .. })));
        let bad_anchor = FfiVerifierConfig { trust_anchors: vec![b"nope".to_vec()], ..Default::default() };
        assert!(matches!(FfiVerifier::new(bad_anchor), Err(FfiError::InvalidTrustAnchor { .. })));
        let verifier = FfiVerifier::new(FfiVerifierConfig::default()).unwrap();
        let bad_transcript = FfiPresentationContext { session_transcript: Some(vec![0xa0]), ..Default::default() };
        let input = FfiInput::Text { text: "x".to_string() };
        assert!(matches!(
            verifier.inspect(input, None, Some(bad_transcript)),
            Err(FfiError::InvalidPresentationContext { .. })
        ));
        let bad_skew = FfiVerifierConfig { clock_skew_secs: Some(86_400), ..Default::default() };
        assert!(matches!(FfiVerifier::new(bad_skew), Err(FfiError::Configuration { .. })));
        assert_eq!(default_limits().max_depth, 32);
        assert!(enabled_formats().contains(&"mdoc".to_string()));
    }

    #[test]
    fn debug_output_holds_no_keys() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-vectors/");
        let json = std::fs::read_to_string(format!("{root}openid4vp/transaction-encrypted.json")).unwrap();
        let transaction = read_transaction(json.clone()).unwrap();
        let stored: serde_json::Value = serde_json::from_str(&json).unwrap();
        let printed = format!("{transaction:?}");
        for secret in ["d", "nonce", "state"].map(|name| {
            stored.pointer(&format!("/responseEncryptionKey/{name}")).or(stored.get(name)).unwrap().as_str().unwrap()
        }) {
            assert!(!printed.contains(secret), "{printed}");
        }
        let signer = FfiRequestSigner {
            private_key_pem: std::fs::read_to_string(format!("{root}keys/verifier-es256.pem")).unwrap(),
            certificate_chain_pem: String::new(),
        };
        let config = FfiVerifierConfig { request_signer: Some(signer), ..Default::default() };
        assert!(!format!("{config:?}").contains("PRIVATE KEY"));
    }
}
