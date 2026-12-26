import Foundation
internal import VCheckLibBindings

/// A credential handed to the verifier.
///
/// Text is never treated as a location: a URL passed here is reported as a
/// URL, not fetched.
public enum CredentialInput: Sendable, Hashable {
    case text(String)
    case data(Data)
}

/// Restricts format detection to one family.
public enum FormatHint: Sendable, Hashable {
    /// SD-JWT VC (`dc+sd-jwt`).
    case sdJwt
    /// JWT-secured W3C credentials and presentations.
    case jwt
    /// JSON W3C credentials and presentations (Data Integrity).
    case w3cJson
    /// ISO mdoc as CBOR, or its base64url / hex text encoding.
    case mdoc
}

/// A verification key you already hold for an issuer or holder.
///
/// Supplying a key means *you* vouch for it. Reports mark signatures checked
/// with it as `KeySource.callerSupplied`.
///
/// A key without an issuer is tried for every credential. If one verifier
/// holds keys of several issuers, scope each key with `issuer:`; otherwise a
/// credential naming issuer A also verifies under the key of issuer B.
public struct KnownKey: Sendable, Hashable {
    let json: String
    let issuer: String?

    /// A public JWK or a JWK Set, as JSON text. Private keys are refused.
    ///
    /// - Parameter issuer: When given, the key applies only to credentials
    ///   whose stated issuer is exactly this identifier. Formats without an
    ///   issuer identifier (mdoc) never match a scoped key.
    public static func jwk(_ json: String, issuer: String? = nil) -> KnownKey {
        KnownKey(json: json, issuer: issuer)
    }
}

/// A certificate you trust as the root of embedded certificate chains
/// (`x5c`, `x5chain`), or as a signer certificate pinned as it is.
///
/// A credential whose chain validates to a trust anchor is reported with
/// `KeySource.trustedCertificate`. For one whose chain reaches no anchor the
/// signature check is `unknown`. Revocation is not checked.
public struct TrustAnchor: Sendable, Hashable {
    let bytes: Data

    /// One DER certificate, or PEM text holding one or more certificates.
    public static func certificate(_ derOrPEM: Data) -> TrustAnchor {
        TrustAnchor(bytes: derOrPEM)
    }
}

/// What you expect of a presentation you requested.
///
/// A holder proof shows possession of a key. Whether it was made for you, in
/// this session, can only be decided against values you chose yourself.
/// Without them `presentationBinding` stays `unknown`.
public struct PresentationContext: Sendable, Hashable {
    /// The nonce (challenge) you put in the request.
    public var nonce: String?
    /// Your own identifier as the holder addressed it (`aud`, `domain`).
    public var audience: String?
    /// Reject holder proofs created longer ago than this, in whole seconds.
    public var maxAge: TimeInterval?
    /// CBOR-encoded ISO 18013-5 `SessionTranscript` of the mdoc session.
    /// Required to verify the device signature.
    public var sessionTranscript: Data?

    public init(
        nonce: String? = nil,
        audience: String? = nil,
        maxAge: TimeInterval? = nil,
        sessionTranscript: Data? = nil
    ) {
        self.nonce = nonce
        self.audience = audience
        self.maxAge = maxAge
        self.sessionTranscript = sessionTranscript
    }
}

/// The time against which validity periods are evaluated.
public enum VerificationClock: Sendable, Hashable {
    /// The device clock at the moment of each call.
    case system
    /// A fixed instant, for reproducible verification and tests.
    case fixed(Date)
}

/// Resource limits applied to untrusted input.
public struct Limits: Sendable, Hashable {
    public var maxInputBytes: Int
    public var maxDepth: Int
    public var maxDisclosures: Int
    public var maxCBORItems: Int
    public var maxCertificates: Int
    public var maxEmbeddedCredentials: Int
    /// Largest decompressed status list accepted, in bytes.
    public var maxStatusListBytes: Int

    /// The limits used when none are given.
    public static var `default`: Limits {
        let limits = defaultLimits()
        return Limits(
            maxInputBytes: Int(clamping: limits.maxInputBytes),
            maxDepth: Int(limits.maxDepth),
            maxDisclosures: Int(limits.maxDisclosures),
            maxCBORItems: Int(limits.maxCborItems),
            maxCertificates: Int(limits.maxCertificates),
            maxEmbeddedCredentials: Int(limits.maxEmbeddedCredentials),
            maxStatusListBytes: Int(clamping: limits.maxStatusListBytes)
        )
    }
}

/// Failures that are not about a credential.
///
/// A credential that is malformed, expired or badly signed never throws: it
/// is described by the ``VerificationReport``.
public enum VerifierError: Error, Sendable, Hashable, LocalizedError {
    /// The verifier was configured inconsistently.
    case configuration(String)
    /// A ``KnownKey`` is not a usable public key.
    case invalidKey(String)
    /// A ``TrustAnchor`` is not a usable certificate.
    case invalidTrustAnchor(String)
    /// A ``PresentationContext`` holds a malformed value.
    case invalidPresentationContext(String)
    /// A ``TrustPack`` could not be loaded: malformed, not signed by one of
    /// the signer keys, or older than the minimum version.
    case invalidTrustPack(String)
    /// A ``Policy`` or ``VerifyContext`` holds a value that is out of range.
    case invalidPolicy(String)
    /// A presentation request cannot be made, or a stored transaction cannot
    /// be read.
    case invalidRequest(String)
    /// The bundled core failed unexpectedly. Please report this as a bug.
    case `internal`(String)

    public var errorDescription: String? {
        switch self {
        case .configuration(let message): "Invalid verifier configuration: \(message)"
        case .invalidKey(let message): "Invalid key: \(message)"
        case .invalidTrustAnchor(let message): "Invalid trust anchor: \(message)"
        case .invalidPresentationContext(let message): "Invalid presentation context: \(message)"
        case .invalidTrustPack(let message): "Invalid trust pack: \(message)"
        case .invalidPolicy(let message): "Invalid policy: \(message)"
        case .invalidRequest(let message): "Invalid presentation request: \(message)"
        case .internal(let message): "Internal verifier error: \(message)"
        }
    }
}

/// Entry point of the SDK. Cheap to copy and safe to share across tasks.
public struct Verifier: Sendable {
    let ffi: FfiVerifier
    let clock: VerificationClock

    /// Creates a verifier that never uses the network.
    ///
    /// - Parameters:
    ///   - knownKeys: Keys you vouch for. Without them, signatures can still be
    ///     checked against key material inside the credential (`x5c`,
    ///     `did:key`, `did:jwk`), which proves integrity but not who issued it.
    ///   - trustAnchors: Certificates you trust as the root of embedded
    ///     certificate chains. See ``TrustAnchor``.
    ///   - trustPacks: The issuers ``verify(_:policy:as:context:resolver:)``
    ///     trusts. `inspect` does not use them, and `verify` uses neither
    ///     `knownKeys` nor `trustAnchors`.
    ///   - requestSigner: Signs OpenID4VP presentation requests. See
    ///     ``PresentationRequest``.
    ///   - clock: Verification time. Defaults to the device clock.
    ///   - clockSkew: Tolerance at validity boundaries in seconds, at most one
    ///     hour. Fractions are rounded up. Defaults to 60 seconds.
    ///   - limits: Resource limits for untrusted input.
    public init(
        knownKeys: [KnownKey] = [],
        trustAnchors: [TrustAnchor] = [],
        trustPacks: [TrustPack] = [],
        requestSigner: RequestSigner? = nil,
        clock: VerificationClock = .system,
        clockSkew: TimeInterval? = nil,
        limits: Limits? = nil
    ) throws {
        var fixedTime: Int64?
        if case .fixed(let date) = clock {
            // Converting a non-finite or out-of-range Double traps; refuse it instead.
            guard let seconds = Int64(exactly: date.timeIntervalSince1970.rounded(.down)) else {
                throw VerifierError.configuration("the fixed verification time is out of range")
            }
            fixedTime = seconds
        }
        var skew: UInt32?
        if let clockSkew {
            guard clockSkew.isFinite, clockSkew >= 0, clockSkew <= 3600 else {
                throw VerifierError.configuration("clock skew must be between 0 and 3600 seconds")
            }
            skew = UInt32(clockSkew.rounded(.up))
        }
        let config = FfiVerifierConfig(
            knownKeys: knownKeys.map { FfiKnownKey(json: $0.json, issuer: $0.issuer) },
            trustAnchors: trustAnchors.map(\.bytes),
            fixedTime: fixedTime,
            clockSkewSecs: skew,
            limits: try limits.map(Mapping.ffiLimits),
            trustPacks: trustPacks.compactMap(\.signed),
            localTrust: trustPacks.compactMap(\.local),
            requestSigner: requestSigner.map {
                FfiRequestSigner(privateKeyPem: $0.privateKeyPEM, certificateChainPem: $0.certificateChainPEM)
            }
        )
        self.clock = clock
        do {
            ffi = try FfiVerifier(config: config)
        } catch {
            throw Mapping.error(error)
        }
    }

    /// A verifier with the default configuration: offline, device clock, no known keys.
    public static func offline() throws -> Verifier {
        try Verifier()
    }

    /// Inspects a credential or presentation and reports what can be
    /// established offline.
    ///
    /// `inspect` never decides whether a credential should be accepted. Read
    /// ``VerificationReport/checks``: issuer trust and revocation status are
    /// not evaluated here. A verdict of ``Verdict/rejected`` means the input
    /// is malformed or a check definitely failed.
    ///
    /// The work runs off the calling actor. Cancellation is honoured before
    /// and after the (short, CPU-bound) analysis.
    ///
    /// - Parameter presentation: For a presentation you requested: the nonce,
    ///   audience or session it must be bound to.
    public func inspect(
        _ input: CredentialInput,
        as format: FormatHint? = nil,
        expecting presentation: PresentationContext? = nil
    ) async throws -> VerificationReport {
        try Task.checkCancellation()
        let report = try await Task.detached(priority: Task.currentPriority) {
            try inspectBlocking(input, as: format, expecting: presentation)
        }.value
        try Task.checkCancellation()
        return report
    }

    /// Synchronous form of ``inspect(_:as:expecting:)``. Avoid calling it on the main thread.
    public func inspectBlocking(
        _ input: CredentialInput,
        as format: FormatHint? = nil,
        expecting presentation: PresentationContext? = nil
    ) throws -> VerificationReport {
        let context = try presentation.map(Mapping.ffiPresentation)
        do {
            return try Mapping.report(ffi.inspect(input: Mapping.ffiInput(input), format: format.map(Mapping.ffiFormat), presentation: context))
        } catch {
            throw Mapping.error(error)
        }
    }
}

/// Facts about the verification core bundled with this package.
public enum VCheckLibInfo {
    /// Version of the Rust core.
    public static var coreVersion: String { VCheckLibBindings.coreVersion() }
    /// Version of the report schema it produces.
    public static var reportSchemaVersion: Int { Int(VCheckLibBindings.reportSchemaVersion()) }
    /// Format families it can inspect.
    public static var enabledFormats: [String] { VCheckLibBindings.enabledFormats() }
}
