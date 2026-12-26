import Foundation

/// Overall outcome. `inspect` only ever produces ``inspected``,
/// ``unsupported`` or ``rejected``; it never produces ``accepted``.
/// `verify` never produces ``inspected``.
///
/// ``inspected`` means nothing failed, not that everything was established:
/// checks may still be `unknown`.
public enum Verdict: String, Sendable, Hashable, CaseIterable {
    /// Every check the policy requires passed. Not produced by `inspect`.
    case accepted
    /// The input is malformed, or a check definitely failed (bad signature,
    /// tampered data, expiry, invalid holder proof, wrong nonce).
    case rejected
    /// A requirement could not be established.
    case incomplete
    /// The format, revision or algorithm is not supported.
    case unsupported
    /// The credential was parsed and its contents reported. No acceptance decision was made.
    case inspected
}

/// The ten independent checks. Every report contains all of them.
public enum CheckID: String, Sendable, Hashable, CaseIterable {
    case format
    case issuerSignature = "issuer_signature"
    case disclosedClaimsIntegrity = "disclosed_claims_integrity"
    case timeValidity = "time_validity"
    case issuerTrust = "issuer_trust"
    case credentialStatus = "credential_status"
    case presentationBinding = "presentation_binding"
    case holderBinding = "holder_binding"
    case profileMatch = "profile_match"
    case humanCheck = "human_check"
}

public enum CheckState: String, Sendable, Hashable, CaseIterable {
    case passed
    case failed
    /// Evaluated, but the answer could not be established.
    case unknown
    case notApplicable = "not_applicable"
    /// Not evaluated by this operation.
    case notRun = "not_run"
}

/// A stable, machine-readable reason. New codes may appear in later
/// versions, so this is an open set: compare against the constants you
/// handle and treat the rest by ``Check/state``.
public struct ReasonCode: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }
    public var description: String { rawValue }
}

public struct Check: Sendable, Hashable {
    public let id: CheckID
    public let state: CheckState
    public let code: ReasonCode
    /// Developer-oriented English explanation. Not for end users, not stable.
    public let detail: String?
}

/// Whether a claim value is protected by a verified issuer signature.
public enum ClaimIntegrity: String, Sendable, Hashable, CaseIterable {
    case verified
    /// Structurally consistent, but the issuer signature could not be verified.
    case unverified
    case failed
}

public struct Claim: Sendable, Hashable {
    /// Claim path, for example `given_name`, `credentialSubject.degree` or
    /// `org.iso.18013.5.1/family_name`.
    public let id: String
    public let value: JSONValue
    public let disclosed: Bool
    public let selectivelyDisclosed: Bool
    public let integrity: ClaimIntegrity
}

/// How the issuer name in a report was obtained. Only ``trustedRegistry``
/// reflects a trust decision.
public enum NameSource: String, Sendable, Hashable, CaseIterable {
    case selfAsserted = "self_asserted"
    case unvalidatedCertificate = "unvalidated_certificate"
    /// Subject of the signing certificate, whose chain validates to one of your trust anchors.
    case validatedCertificate = "validated_certificate"
    /// The name your trust pack registers for the issuer that `verify` found trusted.
    case trustedRegistry = "trusted_registry"
}

/// A profile attribute `verify` read from a disclosed claim that a verified
/// issuer signature covers, for example `studentEligibility`.
public struct Attribute: Sendable, Hashable {
    /// Attribute name defined by the profile.
    public let id: String
    public let value: JSONValue
    /// Identifier of the claim the value comes from.
    public let claim: String
}

public struct Issuer: Sendable, Hashable {
    public let id: String?
    public let displayName: String?
    public let nameSource: NameSource
}

/// Where the key that checked the issuer signature came from.
public enum KeySource: String, Sendable, Hashable, CaseIterable {
    case callerSupplied = "caller_supplied"
    /// Leaf certificate inside the credential. Its chain was not validated.
    case embeddedCertificate = "embedded_certificate"
    /// Leaf certificate inside the credential whose chain validates to one of your trust anchors.
    case trustedCertificate = "trusted_certificate"
    case didKey = "did_key"
    case didJwk = "did_jwk"
}

public struct CertificateInfo: Sendable, Hashable {
    public let subject: String
    public let issuer: String
    public let notBefore: Date
    public let notAfter: Date
    public let serialHex: String
    /// Whether the chain was validated up to one of your trust anchors.
    public let chainValidated: Bool
}

public struct SignatureInfo: Sendable, Hashable {
    public let algorithm: String?
    public let keySource: KeySource?
    public let keyID: String?
    public let certificate: CertificateInfo?
}

public struct Validity: Sendable, Hashable {
    public let issuedAt: Date?
    public let notBefore: Date?
    public let expiresAt: Date?
}

/// What was established about a credential, check by check.
public struct VerificationReport: Sendable, Hashable {
    public let schemaVersion: Int
    public let verdict: Verdict
    /// Format identifier such as `dc+sd-jwt`, `mso_mdoc` or `jwt_vc_json`.
    public let format: String?
    /// The specification revision the credential was processed under.
    public let formatProfile: String?
    public let policyID: String
    public let policyVersion: Int
    public let issuer: Issuer?
    public let credentialTypes: [String]
    public let signature: SignatureInfo
    public let validity: Validity
    public let checks: [Check]
    /// Present when the input parsed. Under ``Verdict/rejected``, read each claim's `integrity`.
    public let claims: [Claim]
    /// Profile attributes established by `verify`. Empty for `inspect`.
    public let attributes: [Attribute]
    /// Reports for credentials contained in a presentation.
    public let embedded: [VerificationReport]
    public let verifiedAt: Date
    public let coreVersion: String
    /// The same report as schema-versioned JSON. Contains claim values:
    /// treat it as personal data.
    public let json: String

    /// The result of one check. Every report contains all ten.
    public func check(_ id: CheckID) -> Check {
        checks.first { $0.id == id }
            ?? Check(id: id, state: .notRun, code: ReasonCode(rawValue: "NOT_EVALUATED"), detail: nil)
    }
}
