import Foundation
internal import VCheckLibBindings

/// Trust data: which issuers `verify` trusts, for which kinds of credential,
/// and how their claims map to profile attributes.
public struct TrustPack: Sendable, Hashable {
    let signed: FfiTrustPack?
    let local: String?

    /// A signed trust pack (a compact JWS).
    ///
    /// - Parameters:
    ///   - signerKeys: Public JWKs or JWK Sets of the signers you accept, as
    ///     JSON text. Obtain them through a channel you trust, for example
    ///     bundled with your app. A key delivered next to the pack proves
    ///     nothing.
    ///   - minimumVersion: Refuse a pack older than this version. Persist the
    ///     version of the last pack you loaded (``Verifier/trustPacks``) and
    ///     pass it here, so an attacker cannot replay an older pack.
    public static func signed(_ pack: Data, signerKeys: [String], minimumVersion: UInt64? = nil) -> TrustPack {
        TrustPack(signed: FfiTrustPack(pack: pack, signerKeys: signerKeys, minimumVersion: minimumVersion), local: nil)
    }

    /// Unsigned trust data that your application registered itself, as the
    /// JSON of a pack payload. Nothing vouches for it but you.
    public static func local(json: String) -> TrustPack {
        TrustPack(signed: nil, local: json)
    }
}

/// Identity of a loaded trust pack.
public struct TrustPackInfo: Sendable, Hashable {
    public let packID: String
    public let version: UInt64
    public let issuedAt: Date
    public let expiresAt: Date?
    public let source: String?
    /// RFC 7638 SHA-256 thumbprint of the key that verified the pack.
    /// `nil` for local trust data.
    public let signerFingerprint: String?
}

/// What a credential must satisfy to be accepted.
public struct Policy: Sendable, Hashable {
    /// Stable policy identifier, for example `student.eligibility`.
    public let id: String
    let institution: String?
    var allowStatic = false
    /// Accept status lists fetched at most this long ago. Defaults to one
    /// day. A shorter time to live stated by the list always applies.
    public var statusMaxAge: TimeInterval?

    /// A trusted issuer states, in a credential that is valid, unrevoked and
    /// presented by its holder to this verifier, that the subject is a student.
    public static var studentEligibility: Policy { Policy(id: "student.eligibility", institution: nil) }

    /// As ``studentEligibility``, and the issuer is the one your trust pack
    /// registers under `issuerID`.
    public static func studentInstitution(_ issuerID: String) -> Policy {
        Policy(id: "student.institution", institution: issuerID)
    }

    /// As ``studentEligibility``, and the credential discloses a name or
    /// portrait that a person compared with the presenter. The comparison is
    /// yours: see ``VerifyContext/humanCheckConfirmed``.
    public static var studentPerson: Policy { Policy(id: "student.person", institution: nil) }

    /// Accepts a credential that was not presented with a holder proof bound
    /// to this session, such as a static QR code. The presenter is then not
    /// verified: say so in your user interface.
    public func allowingStaticCredential() -> Policy {
        var policy = self
        policy.allowStatic = true
        return policy
    }
}

/// A resource you fetched for the verifier, such as a status list.
public struct Resource: Sendable, Hashable {
    /// The URL exactly as the verifier asked for it.
    public var url: String
    public var data: Data
    public var fetchedAt: Date

    public init(url: String, data: Data, fetchedAt: Date) {
        self.url = url
        self.data = data
        self.fetchedAt = fetchedAt
    }
}

/// Fetches the resources `verify` asks for.
///
/// VCheckLib performs no network I/O of its own. The URL comes from a
/// credential, which is untrusted input: fetch `https` URLs only, refuse
/// redirects to other schemes and to private addresses, and limit the
/// response size and the time you wait.
public protocol ResourceResolver: Sendable {
    func fetch(_ url: String) async throws -> Data
}

/// Per-call inputs to `verify`.
public struct VerifyContext: Sendable, Hashable {
    /// The nonce, audience or session a presentation must be bound to.
    public var presentation: PresentationContext?
    /// Resources you already fetched.
    public var resources: [Resource]
    /// A person compared the disclosed name or portrait with the presenter.
    /// Only consulted by policies that require a human check.
    public var humanCheckConfirmed: Bool

    public init(
        presentation: PresentationContext? = nil,
        resources: [Resource] = [],
        humanCheckConfirmed: Bool = false
    ) {
        self.presentation = presentation
        self.resources = resources
        self.humanCheckConfirmed = humanCheckConfirmed
    }
}

extension Verifier {
    /// The trust packs this verifier loaded.
    public var trustPacks: [TrustPackInfo] {
        ffi.trustPacks().map(Mapping.trustPackInfo)
    }

    func ffiContext(_ context: VerifyContext) throws -> FfiVerifyContext {
        FfiVerifyContext(
            presentation: try context.presentation.map(Mapping.ffiPresentation),
            resources: try context.resources.map {
                FfiResource(url: $0.url, bytes: $0.data, fetchedAt: try Mapping.unixSeconds($0.fetchedAt, "fetchedAt"))
            },
            humanCheckConfirmed: context.humanCheckConfirmed
        )
    }

    static func ffiPolicy(_ policy: Policy) throws -> FfiPolicy {
        var maxAge: UInt32?
        if let age = policy.statusMaxAge {
            guard age.isFinite, age >= 0, age <= Double(UInt32.max) else {
                throw VerifierError.invalidPolicy("statusMaxAge is out of range")
            }
            maxAge = UInt32(age.rounded(.down))
        }
        return FfiPolicy(
            id: policy.id,
            institution: policy.institution,
            allowStaticCredential: policy.allowStatic,
            statusMaxAgeSecs: maxAge
        )
    }

    /// Decides whether a credential satisfies `policy`, using the issuers of
    /// your trust packs.
    ///
    /// The verdict is ``Verdict/accepted`` only when every check the policy
    /// requires passed. ``Verdict/incomplete`` means nothing failed but
    /// something could not be established: an issuer that is not in a trust
    /// pack, a status list that was not supplied, a missing holder proof.
    ///
    /// - Parameter resolver: Fetches the status lists that `context` does not
    ///   hold. Without one nothing is fetched. A list that cannot be fetched
    ///   leaves the status check `unknown`.
    public func verify(
        _ input: CredentialInput,
        policy: Policy,
        as format: FormatHint? = nil,
        context: VerifyContext = VerifyContext(),
        resolver: (any ResourceResolver)? = nil
    ) async throws -> VerificationReport {
        try Task.checkCancellation()
        var context = context
        if let resolver {
            let urls = try await Task.detached(priority: Task.currentPriority) { [context] in
                try requiredResources(for: input, as: format, context: context)
            }.value
            for url in urls {
                try Task.checkCancellation()
                let data: Data
                do {
                    data = try await resolver.fetch(url)
                } catch is CancellationError {
                    throw CancellationError()
                } catch {
                    // A list that cannot be fetched leaves the status unknown.
                    continue
                }
                let fetchedAt: Date =
                    switch clock {
                    case .system: Date()
                    case .fixed(let date): date
                    }
                context.resources.append(Resource(url: url, data: data, fetchedAt: fetchedAt))
            }
            try Task.checkCancellation()
        }
        let report = try await Task.detached(priority: Task.currentPriority) { [context] in
            try verifyBlocking(input, policy: policy, as: format, context: context)
        }.value
        try Task.checkCancellation()
        return report
    }

    /// Synchronous form of ``verify(_:policy:as:context:resolver:)`` that never fetches.
    /// Avoid calling it on the main thread.
    public func verifyBlocking(
        _ input: CredentialInput,
        policy: Policy,
        as format: FormatHint? = nil,
        context: VerifyContext = VerifyContext()
    ) throws -> VerificationReport {
        let ffiPolicy = try Self.ffiPolicy(policy)
        do {
            return try Mapping.report(
                ffi.verify(
                    input: Mapping.ffiInput(input),
                    format: format.map(Mapping.ffiFormat),
                    policy: ffiPolicy,
                    context: try ffiContext(context)
                )
            )
        } catch {
            throw Mapping.error(error)
        }
    }

    /// URLs `verify` needs for `input` that `context` does not hold yet.
    public func requiredResources(
        for input: CredentialInput,
        as format: FormatHint? = nil,
        context: VerifyContext = VerifyContext()
    ) throws -> [String] {
        do {
            return try ffi.requiredResources(
                input: Mapping.ffiInput(input),
                format: format.map(Mapping.ffiFormat),
                context: try ffiContext(context)
            )
        } catch {
            throw Mapping.error(error)
        }
    }
}
