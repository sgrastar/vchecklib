//! Typed verification report (spec section 5).
//!
//! A [`Report`] never contains the raw credential, undisclosed data or key
//! material. Every report carries all ten checks; a check that was not
//! evaluated says so explicitly instead of being omitted.

use crate::time;
use serde_json::{json, Map, Value};

/// Version of the JSON shape produced by [`Report::to_json`].
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Final verdict of a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Every check required by the selected policy passed. Never produced by `inspect`.
    Accepted,
    /// A definite failure: malformed input, bad signature, expiry, mismatch.
    Rejected,
    /// Something required could not be established (trust, status, holder proof).
    Incomplete,
    /// The format, revision or algorithm is not supported by this build.
    Unsupported,
    /// The credential was parsed and its checks are listed; no acceptance decision was made.
    Inspected,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Accepted => "accepted",
            Verdict::Rejected => "rejected",
            Verdict::Incomplete => "incomplete",
            Verdict::Unsupported => "unsupported",
            Verdict::Inspected => "inspected",
        }
    }
}

/// The independent axes of verification (spec section 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckId {
    Format,
    IssuerSignature,
    DisclosedClaimsIntegrity,
    TimeValidity,
    IssuerTrust,
    CredentialStatus,
    PresentationBinding,
    HolderBinding,
    ProfileMatch,
    HumanCheck,
}

impl CheckId {
    /// All checks, in the order they appear in every report.
    pub const ALL: [CheckId; 10] = [
        CheckId::Format,
        CheckId::IssuerSignature,
        CheckId::DisclosedClaimsIntegrity,
        CheckId::TimeValidity,
        CheckId::IssuerTrust,
        CheckId::CredentialStatus,
        CheckId::PresentationBinding,
        CheckId::HolderBinding,
        CheckId::ProfileMatch,
        CheckId::HumanCheck,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CheckId::Format => "format",
            CheckId::IssuerSignature => "issuer_signature",
            CheckId::DisclosedClaimsIntegrity => "disclosed_claims_integrity",
            CheckId::TimeValidity => "time_validity",
            CheckId::IssuerTrust => "issuer_trust",
            CheckId::CredentialStatus => "credential_status",
            CheckId::PresentationBinding => "presentation_binding",
            CheckId::HolderBinding => "holder_binding",
            CheckId::ProfileMatch => "profile_match",
            CheckId::HumanCheck => "human_check",
        }
    }
}

/// Outcome of a single check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckState {
    Passed,
    Failed,
    /// Could not be determined with the information available.
    Unknown,
    /// Does not apply to this credential or operation; the code says why.
    NotApplicable,
    /// Deliberately not evaluated by this operation.
    NotRun,
}

impl CheckState {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckState::Passed => "passed",
            CheckState::Failed => "failed",
            CheckState::Unknown => "unknown",
            CheckState::NotApplicable => "not_applicable",
            CheckState::NotRun => "not_run",
        }
    }
}

macro_rules! reason_codes {
    ($($(#[$doc:meta])* $variant:ident => $text:literal,)+) => {
        /// Stable machine-readable reason attached to every check.
        ///
        /// The string form is part of the public contract: codes are added, never
        /// renamed or reused.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum ReasonCode {
            $($(#[$doc])* $variant,)+
        }

        impl ReasonCode {
            /// Every code known to this version.
            pub const ALL: &'static [ReasonCode] = &[$(ReasonCode::$variant,)+];

            pub fn as_str(self) -> &'static str {
                match self {
                    $(ReasonCode::$variant => $text,)+
                }
            }
        }
    };
}

reason_codes! {
    // ---- format ----
    FormatRecognized => "FORMAT_RECOGNIZED",
    FormatUnrecognized => "FORMAT_UNRECOGNIZED",
    /// The format is known but was compiled out of this build.
    FormatNotEnabled => "FORMAT_NOT_ENABLED",
    InputEmpty => "INPUT_EMPTY",
    InputTooLarge => "INPUT_TOO_LARGE",
    /// The input is a URL. vchecklib never fetches a URL it was merely handed as text.
    InputIsUrl => "INPUT_IS_URL",
    InputIsPresentationRequest => "INPUT_IS_PRESENTATION_REQUEST",
    InputIsEncrypted => "INPUT_IS_ENCRYPTED",
    JwtNotACredential => "JWT_NOT_A_CREDENTIAL",
    MalformedJws => "MALFORMED_JWS",
    MalformedJson => "MALFORMED_JSON",
    JsonDuplicateKey => "JSON_DUPLICATE_KEY",
    NestingTooDeep => "NESTING_TOO_DEEP",
    MalformedBase64 => "MALFORMED_BASE64",
    MalformedSdJwt => "MALFORMED_SD_JWT",
    MalformedDisclosure => "MALFORMED_DISCLOSURE",
    MalformedCbor => "MALFORMED_CBOR",
    CborDuplicateKey => "CBOR_DUPLICATE_KEY",
    MalformedCose => "MALFORMED_COSE",
    MalformedMdoc => "MALFORMED_MDOC",
    MalformedCredential => "MALFORMED_CREDENTIAL",
    LimitExceeded => "LIMIT_EXCEEDED",
    UnsupportedTyp => "UNSUPPORTED_TYP",
    /// `vc+sd-jwt` is ambiguous between superseded SD-JWT VC drafts and W3C VC-JOSE-COSE.
    UnsupportedLegacyVcSdJwt => "UNSUPPORTED_LEGACY_VC_SD_JWT",
    UnsupportedCriticalHeader => "UNSUPPORTED_CRITICAL_HEADER",
    UnsupportedSdAlg => "UNSUPPORTED_SD_ALG",
    UnsupportedDigestAlgorithm => "UNSUPPORTED_DIGEST_ALGORITHM",
    UnsupportedCryptosuite => "UNSUPPORTED_CRYPTOSUITE",
    UnsupportedProofType => "UNSUPPORTED_PROOF_TYPE",
    UnsupportedMultipleProofs => "UNSUPPORTED_MULTIPLE_PROOFS",
    UnsupportedMdocVersion => "UNSUPPORTED_MDOC_VERSION",
    UnsupportedCredentialProfile => "UNSUPPORTED_CREDENTIAL_PROFILE",

    // ---- issuer_signature ----
    SignatureValid => "SIGNATURE_VALID",
    SignatureInvalid => "SIGNATURE_INVALID",
    SignatureMissing => "SIGNATURE_MISSING",
    /// `none` or a symmetric algorithm; never acceptable for a credential.
    AlgorithmNotAllowed => "ALGORITHM_NOT_ALLOWED",
    AlgorithmUnsupported => "ALGORITHM_UNSUPPORTED",
    /// No verification key was supplied and none could be derived offline.
    KeyNotAvailable => "KEY_NOT_AVAILABLE",
    KeyAlgorithmMismatch => "KEY_ALGORITHM_MISMATCH",
    KeyInvalid => "KEY_INVALID",
    KeyTypeUnsupported => "KEY_TYPE_UNSUPPORTED",
    /// The signature verifies under a key that is not demonstrably the issuer's.
    SignatureValidKeyNotBoundToIssuer => "SIGNATURE_VALID_KEY_NOT_BOUND_TO_ISSUER",
    MalformedCertificate => "MALFORMED_CERTIFICATE",
    /// The embedded chain leads to a caller-supplied trust anchor but breaks a path rule.
    CertificateChainInvalid => "CERTIFICATE_CHAIN_INVALID",
    CertificateExpired => "CERTIFICATE_EXPIRED",
    CertificateNotYetValid => "CERTIFICATE_NOT_YET_VALID",
    /// The chain uses a signature algorithm or critical extension this build does not process.
    CertificateChainUnsupported => "CERTIFICATE_CHAIN_UNSUPPORTED",
    CertificateNotAnchored => "CERTIFICATE_NOT_ANCHORED",
    ProofPurposeMismatch => "PROOF_PURPOSE_MISMATCH",
    ProofContextMismatch => "PROOF_CONTEXT_MISMATCH",
    MalformedProof => "MALFORMED_PROOF",
    IssuerMismatch => "ISSUER_MISMATCH",
    /// A presentation container: issuer signatures are reported per embedded credential.
    SeeEmbeddedCredentials => "SEE_EMBEDDED_CREDENTIALS",

    // ---- disclosed_claims_integrity ----
    DisclosuresValid => "DISCLOSURES_VALID",
    ClaimsCoveredBySignature => "CLAIMS_COVERED_BY_SIGNATURE",
    DigestsValid => "DIGESTS_VALID",
    /// Digests are consistent, but the signature protecting them was not verified.
    IntegrityRequiresSignature => "INTEGRITY_REQUIRES_SIGNATURE",
    UnreferencedDisclosure => "UNREFERENCED_DISCLOSURE",
    DuplicateDigest => "DUPLICATE_DIGEST",
    DuplicateDisclosure => "DUPLICATE_DISCLOSURE",
    DisclosureClaimConflict => "DISCLOSURE_CLAIM_CONFLICT",
    DisclosureForbiddenClaim => "DISCLOSURE_FORBIDDEN_CLAIM",
    DigestMismatch => "DIGEST_MISMATCH",
    DigestMissing => "DIGEST_MISSING",
    DocTypeMismatch => "DOCTYPE_MISMATCH",
    NotEvaluated => "NOT_EVALUATED",

    // ---- time_validity ----
    WithinValidity => "WITHIN_VALIDITY",
    Expired => "EXPIRED",
    NotYetValid => "NOT_YET_VALID",
    NoValidityInfo => "NO_VALIDITY_INFO",
    InvalidTimeClaim => "INVALID_TIME_CLAIM",

    // ---- issuer_trust / credential_status / profile / human ----
    TrustNotEvaluated => "TRUST_NOT_EVALUATED",
    StatusNotProvided => "STATUS_NOT_PROVIDED",
    StatusNotChecked => "STATUS_NOT_CHECKED",
    ProfileNotEvaluated => "PROFILE_NOT_EVALUATED",
    HumanCheckNotRequested => "HUMAN_CHECK_NOT_REQUESTED",

    // ---- verify: issuer_trust ----
    IssuerTrusted => "ISSUER_TRUSTED",
    IssuerNotTrusted => "ISSUER_NOT_TRUSTED",
    IssuerNotAuthorizedForType => "ISSUER_NOT_AUTHORIZED_FOR_TYPE",
    TrustPackExpired => "TRUST_PACK_EXPIRED",
    TrustStoreRequired => "TRUST_STORE_REQUIRED",
    TrustRequiresSignature => "TRUST_REQUIRES_SIGNATURE",

    // ---- verify: credential_status ----
    StatusValid => "STATUS_VALID",
    StatusRevoked => "STATUS_REVOKED",
    StatusSuspended => "STATUS_SUSPENDED",
    StatusResourceRequired => "STATUS_RESOURCE_REQUIRED",
    StatusStale => "STATUS_STALE",
    StatusListExpired => "STATUS_LIST_EXPIRED",
    StatusListInvalid => "STATUS_LIST_INVALID",
    StatusListSignatureUnverified => "STATUS_LIST_SIGNATURE_UNVERIFIED",
    StatusIndexOutOfRange => "STATUS_INDEX_OUT_OF_RANGE",
    StatusMethodUnsupported => "STATUS_METHOD_UNSUPPORTED",
    StatusValueUnsupported => "STATUS_VALUE_UNSUPPORTED",
    StatusRequiredMissing => "STATUS_REQUIRED_MISSING",
    StatusReferenceMalformed => "STATUS_REFERENCE_MALFORMED",
    StatusRequiresTrustedIssuer => "STATUS_REQUIRES_TRUSTED_ISSUER",

    // ---- verify: profile_match / human_check ----
    QualificationMatch => "QUALIFICATION_MATCH",
    QualificationMismatch => "QUALIFICATION_MISMATCH",
    QualificationExpired => "QUALIFICATION_EXPIRED",
    RequiredClaimNotDisclosed => "REQUIRED_CLAIM_NOT_DISCLOSED",
    ValidityBasisMissing => "VALIDITY_BASIS_MISSING",
    ProfileNotAvailable => "PROFILE_NOT_AVAILABLE",
    InstitutionMismatch => "INSTITUTION_MISMATCH",
    VerifyPresentationUnsupported => "VERIFY_PRESENTATION_UNSUPPORTED",
    HumanCheckRequired => "HUMAN_CHECK_REQUIRED",
    HumanCheckConfirmed => "HUMAN_CHECK_CONFIRMED",

    // ---- presentation_binding / holder_binding ----
    NoPresentation => "NO_PRESENTATION",
    /// Nonce, audience or session data can only be checked against the original request.
    PresentationContextRequired => "PRESENTATION_CONTEXT_REQUIRED",
    /// The holder proof is bound to the nonce and audience (or session) the caller expected.
    PresentationBindingValid => "PRESENTATION_BINDING_VALID",
    NonceMismatch => "NONCE_MISMATCH",
    AudienceMismatch => "AUDIENCE_MISMATCH",
    /// The holder proof is dated in the future or is older than the caller allows.
    PresentationProofTimeInvalid => "PRESENTATION_PROOF_TIME_INVALID",
    HolderProofValid => "HOLDER_PROOF_VALID",
    HolderProofInvalid => "HOLDER_PROOF_INVALID",
    HolderProofMalformed => "HOLDER_PROOF_MALFORMED",
    HolderProofNotPresented => "HOLDER_PROOF_NOT_PRESENTED",
    HolderKeyMissing => "HOLDER_KEY_MISSING",
    HolderKeyNotAvailable => "HOLDER_KEY_NOT_AVAILABLE",
    /// The holder proof verifies, but the issuer signature that vouches for the holder key did not.
    HolderKeyNotAuthenticated => "HOLDER_KEY_NOT_AUTHENTICATED",
    /// Two places that must name the same holder disagree.
    HolderMismatch => "HOLDER_MISMATCH",
    SdHashMismatch => "SD_HASH_MISMATCH",
    NoHolderBinding => "NO_HOLDER_BINDING",
    /// mdoc DeviceAuth needs the SessionTranscript of the presentation session.
    DeviceAuthNotVerified => "DEVICE_AUTH_NOT_VERIFIED",
    /// mdoc `deviceMac` needs the reader's private session key, which the verifier does not hold.
    DeviceMacNotSupported => "DEVICE_MAC_NOT_SUPPORTED",

    // ---- OpenID4VP response ----
    /// Every presented credential was accepted and the request is answered in full.
    ResponseSatisfiesRequest => "RESPONSE_SATISFIES_REQUEST",
    ResponseCredentialRejected => "RESPONSE_CREDENTIAL_REJECTED",
    ResponseCredentialIncomplete => "RESPONSE_CREDENTIAL_INCOMPLETE",
    ResponseCredentialUnsupported => "RESPONSE_CREDENTIAL_UNSUPPORTED",
    ResponseMalformed => "RESPONSE_MALFORMED",
    /// The wallet answered with an error instead of a presentation.
    ResponseErrorReturned => "RESPONSE_ERROR_RETURNED",
    ResponseStateMismatch => "RESPONSE_STATE_MISMATCH",
    /// The response answers a credential query the request did not contain.
    ResponseUnexpectedCredential => "RESPONSE_UNEXPECTED_CREDENTIAL",
    ResponseTooManyPresentations => "RESPONSE_TOO_MANY_PRESENTATIONS",
    ResponseRequiredCredentialMissing => "RESPONSE_REQUIRED_CREDENTIAL_MISSING",
    /// The request asked for an encrypted response and this one is not.
    ResponseNotEncrypted => "RESPONSE_NOT_ENCRYPTED",
    /// The response cannot be decrypted with the key of the transaction.
    ResponseDecryptionFailed => "RESPONSE_DECRYPTION_FAILED",
    TransactionExpired => "TRANSACTION_EXPIRED",
    /// A response to the transaction was evaluated before: a replay.
    TransactionAlreadyUsed => "TRANSACTION_ALREADY_USED",

    // ---- OpenID4VP response: one presentation against its credential query ----
    DcqlMatch => "DCQL_MATCH",
    DcqlFormatMismatch => "DCQL_FORMAT_MISMATCH",
    DcqlTypeMismatch => "DCQL_TYPE_MISMATCH",
    /// A claim the request required is not disclosed.
    DcqlClaimMissing => "DCQL_CLAIM_MISSING",
    DcqlClaimValueMismatch => "DCQL_CLAIM_VALUE_MISMATCH",
    DcqlFormatUnsupported => "DCQL_FORMAT_UNSUPPORTED",
    DcqlHolderBindingNotVerified => "DCQL_HOLDER_BINDING_NOT_VERIFIED",
    DcqlTrustedAuthorityNotMatched => "DCQL_TRUSTED_AUTHORITY_NOT_MATCHED",
}

/// One evaluated check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub id: CheckId,
    pub state: CheckState,
    pub code: ReasonCode,
    /// Developer-facing English explanation. Never contains claim values.
    pub detail: Option<String>,
}

/// Whether a claim value is protected by a verified issuer signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimIntegrity {
    /// Covered by an issuer signature that verified.
    Verified,
    /// Structurally consistent, but the issuer signature could not be verified.
    Unverified,
    /// The issuer signature or the digest protecting this value failed.
    Failed,
}

impl ClaimIntegrity {
    pub fn as_str(self) -> &'static str {
        match self {
            ClaimIntegrity::Verified => "verified",
            ClaimIntegrity::Unverified => "unverified",
            ClaimIntegrity::Failed => "failed",
        }
    }
}

/// A claim presented to the verifier.
#[derive(Debug, Clone, PartialEq)]
pub struct Claim {
    /// Claim path, e.g. `given_name`, `credentialSubject.degree` or
    /// `org.iso.18013.5.1/family_name`.
    pub id: String,
    pub value: Value,
    /// Always `true`: undisclosed claims are never listed.
    pub disclosed: bool,
    /// `true` when the value (or part of it) arrived through selective disclosure.
    pub selectively_disclosed: bool,
    pub integrity: ClaimIntegrity,
}

/// How the issuer name in a report was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameSource {
    /// Taken from the credential itself; not vouched for by any trust source.
    SelfAsserted,
    /// Subject of the embedded signing certificate; the chain was not validated.
    UnvalidatedCertificate,
    /// Subject of the embedded signing certificate, whose chain validates to
    /// a caller-supplied trust anchor.
    ValidatedCertificate,
    /// Name the trust store registers for the issuer (`verify` only).
    TrustedRegistry,
}

impl NameSource {
    pub fn as_str(self) -> &'static str {
        match self {
            NameSource::SelfAsserted => "self_asserted",
            NameSource::UnvalidatedCertificate => "unvalidated_certificate",
            NameSource::ValidatedCertificate => "validated_certificate",
            NameSource::TrustedRegistry => "trusted_registry",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerInfo {
    pub id: Option<String>,
    pub display_name: Option<String>,
    pub name_source: NameSource,
}

/// Where the key used for signature verification came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// Supplied by the caller through `InspectOptions::known_keys`.
    CallerSupplied,
    /// Leaf certificate embedded in the credential (`x5c` / `x5chain`). Chain not validated.
    EmbeddedCertificate,
    /// Embedded leaf certificate whose chain validates to a caller-supplied trust anchor.
    TrustedCertificate,
    /// Derived from a `did:key` identifier.
    DidKey,
    /// Derived from a `did:jwk` identifier.
    DidJwk,
}

impl KeySource {
    pub fn as_str(self) -> &'static str {
        match self {
            KeySource::CallerSupplied => "caller_supplied",
            KeySource::EmbeddedCertificate => "embedded_certificate",
            KeySource::TrustedCertificate => "trusted_certificate",
            KeySource::DidKey => "did_key",
            KeySource::DidJwk => "did_jwk",
        }
    }
}

/// Summary of the embedded signing certificate, when one was used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    pub serial_hex: String,
    /// Whether the chain was validated up to a caller-supplied trust anchor.
    pub chain_validated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SignatureInfo {
    pub algorithm: Option<String>,
    pub key_source: Option<KeySource>,
    pub key_id: Option<String>,
    pub certificate: Option<CertificateInfo>,
}

/// Signed validity window, as Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Validity {
    pub issued_at: Option<i64>,
    pub not_before: Option<i64>,
    pub expires_at: Option<i64>,
}

/// Result of inspecting one credential or presentation.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub schema_version: u32,
    pub verdict: Verdict,
    /// Format identifier such as `dc+sd-jwt`, `mso_mdoc`, `jwt_vc_json`, `vc+jwt`, `ldp_vc`.
    pub format: Option<String>,
    /// The pinned specification revision or profile the input was processed under.
    pub format_profile: Option<String>,
    pub policy_id: String,
    pub policy_version: u32,
    pub issuer: Option<IssuerInfo>,
    /// `vct`, `docType` or the W3C `type` values.
    pub credential_types: Vec<String>,
    pub signature: SignatureInfo,
    pub validity: Validity,
    pub checks: Vec<Check>,
    pub claims: Vec<Claim>,
    /// Reports for credentials carried inside a presentation or multi-document response.
    pub embedded: Vec<Report>,
    /// The injected verification time, as Unix seconds.
    pub verified_at: i64,
    pub core_version: String,
    /// Attributes normalized by the profile that `verify` applied, such as
    /// `studentEligibility`. Always empty for `inspect`.
    pub attributes: Vec<Attribute>,
    /// Authority key identifiers of the issuer's certificates on the path
    /// that was validated up to a trust anchor. Set only when the issuer
    /// signature was verified through that path; not part of the JSON.
    pub(crate) authority_key_ids: Vec<Vec<u8>>,
}

/// A profile attribute, taken from a claim whose integrity was verified.
#[derive(Debug, Clone, PartialEq)]
pub struct Attribute {
    /// Normalized name, for example `institution` or `studentEligibility`.
    pub id: String,
    pub value: Value,
    /// Identifier of the claim the value was taken from.
    pub claim: String,
}

impl Report {
    /// Look up a check by id. Every report contains every check.
    pub fn check(&self, id: CheckId) -> &Check {
        self.checks.iter().find(|c| c.id == id).expect("reports always contain all checks")
    }

    /// Serialize to the public JSON shape (`schemaVersion` 1).
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("schemaVersion".into(), json!(self.schema_version));
        m.insert("verdict".into(), json!(self.verdict.as_str()));
        m.insert("format".into(), json!(self.format));
        m.insert("formatProfile".into(), json!(self.format_profile));
        m.insert("policyId".into(), json!(self.policy_id));
        m.insert("policyVersion".into(), json!(self.policy_version));
        m.insert(
            "issuer".into(),
            match &self.issuer {
                Some(i) => json!({
                    "id": i.id,
                    "displayName": i.display_name,
                    "nameSource": i.name_source.as_str(),
                }),
                None => Value::Null,
            },
        );
        m.insert("credentialTypes".into(), json!(self.credential_types));
        m.insert(
            "signature".into(),
            json!({
                "algorithm": self.signature.algorithm,
                "keySource": self.signature.key_source.map(KeySource::as_str),
                "keyId": self.signature.key_id,
                "certificate": self.signature.certificate.as_ref().map(|c| json!({
                    "subject": c.subject,
                    "issuer": c.issuer,
                    "notBefore": time::format_rfc3339(c.not_before),
                    "notAfter": time::format_rfc3339(c.not_after),
                    "serialHex": c.serial_hex,
                    "chainValidated": c.chain_validated,
                })),
            }),
        );
        m.insert(
            "validity".into(),
            json!({
                "issuedAt": self.validity.issued_at.map(time::format_rfc3339),
                "notBefore": self.validity.not_before.map(time::format_rfc3339),
                "expiresAt": self.validity.expires_at.map(time::format_rfc3339),
            }),
        );
        m.insert(
            "checks".into(),
            Value::Array(
                self.checks
                    .iter()
                    .map(|c| {
                        json!({
                            "id": c.id.as_str(),
                            "state": c.state.as_str(),
                            "code": c.code.as_str(),
                            "detail": c.detail,
                        })
                    })
                    .collect(),
            ),
        );
        m.insert(
            "claims".into(),
            Value::Array(
                self.claims
                    .iter()
                    .map(|c| {
                        json!({
                            "id": c.id,
                            "value": c.value,
                            "disclosed": c.disclosed,
                            "selectivelyDisclosed": c.selectively_disclosed,
                            "integrity": c.integrity.as_str(),
                        })
                    })
                    .collect(),
            ),
        );
        m.insert("embedded".into(), Value::Array(self.embedded.iter().map(Report::to_json).collect()));
        m.insert(
            "attributes".into(),
            Value::Array(
                self.attributes.iter().map(|a| json!({"id": a.id, "value": a.value, "claim": a.claim})).collect(),
            ),
        );
        m.insert("verifiedAt".into(), json!(time::format_rfc3339(self.verified_at)));
        m.insert("coreVersion".into(), json!(self.core_version));
        Value::Object(m)
    }

    /// Compact JSON text of [`Report::to_json`].
    pub fn to_json_string(&self) -> String {
        self.to_json().to_string()
    }
}

/// Policy id reported by `inspect`.
pub const POLICY_INSPECT_GENERIC: &str = "inspect.generic";

/// Mutable report under construction. Starts with the defaults that apply to
/// `inspect`: nothing is claimed until an adapter establishes it.
#[derive(Debug, Clone)]
pub(crate) struct ReportBuilder {
    pub report: Report,
    /// For `verify`: which caller-supplied key or trust anchor (by position
    /// in the options) the issuer signature was verified with.
    pub key_origin: Option<(KeySource, usize)>,
    /// For `verify`: the status reference the credential carries.
    pub status: Option<crate::status::StatusRef>,
}

impl ReportBuilder {
    pub fn new(now: i64) -> Self {
        let default = |id: CheckId| {
            let (state, code) = match id {
                CheckId::Format => (CheckState::Unknown, ReasonCode::FormatUnrecognized),
                CheckId::IssuerSignature => (CheckState::NotRun, ReasonCode::NotEvaluated),
                CheckId::DisclosedClaimsIntegrity => (CheckState::NotRun, ReasonCode::NotEvaluated),
                CheckId::TimeValidity => (CheckState::NotRun, ReasonCode::NotEvaluated),
                CheckId::IssuerTrust => (CheckState::NotRun, ReasonCode::TrustNotEvaluated),
                CheckId::CredentialStatus => (CheckState::NotRun, ReasonCode::NotEvaluated),
                CheckId::PresentationBinding => (CheckState::NotRun, ReasonCode::NotEvaluated),
                CheckId::HolderBinding => (CheckState::NotRun, ReasonCode::NotEvaluated),
                CheckId::ProfileMatch => (CheckState::NotApplicable, ReasonCode::ProfileNotEvaluated),
                CheckId::HumanCheck => (CheckState::NotApplicable, ReasonCode::HumanCheckNotRequested),
            };
            Check { id, state, code, detail: None }
        };
        ReportBuilder {
            report: Report {
                schema_version: REPORT_SCHEMA_VERSION,
                verdict: Verdict::Unsupported,
                format: None,
                format_profile: None,
                policy_id: POLICY_INSPECT_GENERIC.to_string(),
                policy_version: 1,
                issuer: None,
                credential_types: Vec::new(),
                signature: SignatureInfo::default(),
                validity: Validity::default(),
                checks: CheckId::ALL.iter().map(|id| default(*id)).collect(),
                claims: Vec::new(),
                embedded: Vec::new(),
                verified_at: now,
                core_version: crate::CORE_VERSION.to_string(),
                attributes: Vec::new(),
                authority_key_ids: Vec::new(),
            },
            key_origin: None,
            status: None,
        }
    }

    pub fn set(&mut self, id: CheckId, state: CheckState, code: ReasonCode) {
        self.set_detail(id, state, code, None::<String>);
    }

    pub fn set_detail(&mut self, id: CheckId, state: CheckState, code: ReasonCode, detail: Option<impl Into<String>>) {
        let check = self.report.checks.iter_mut().find(|c| c.id == id).expect("all checks present");
        check.state = state;
        check.code = code;
        check.detail = detail.map(Into::into);
    }

    pub fn state(&self, id: CheckId) -> CheckState {
        self.report.check(id).state
    }

    pub fn format(&mut self, format: &str, profile: &str) {
        self.report.format = Some(format.to_string());
        self.report.format_profile = Some(profile.to_string());
    }
}
