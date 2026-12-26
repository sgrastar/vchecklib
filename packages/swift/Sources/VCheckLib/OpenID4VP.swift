import Foundation
internal import VCheckLibBindings

/// The key and certificate chain that sign your presentation requests, as
/// wallets that follow HAIP require.
public struct RequestSigner: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    let privateKeyPEM: String
    let certificateChainPEM: String

    /// - Parameters:
    ///   - privateKeyPEM: An ECDSA P-256 private key in PKCS#8 form
    ///     (`-----BEGIN PRIVATE KEY-----`), not encrypted.
    ///   - certificateChainPEM: Its certificate first, then any intermediate
    ///     certificates. Leave the root out. The certificate must not be
    ///     self-signed.
    public init(privateKeyPEM: String, certificateChainPEM: String) {
        self.privateKeyPEM = privateKeyPEM
        self.certificateChainPEM = certificateChainPEM
    }

    public var description: String { "RequestSigner(<redacted>)" }
    public var debugDescription: String { description }
}

/// What you choose for one OpenID4VP presentation request. Only the response
/// URI is required.
///
/// With a ``RequestSigner`` in the verifier, the defaults give the request
/// HAIP wallets expect: the `x509_hash` client identifier, a signed request
/// object that you serve at ``requestURI``, and an encrypted response.
/// Without one, the request is unsigned and the response is still encrypted.
public struct PresentationRequest: Sendable, Hashable {
    /// The HTTPS URL the wallet posts its response to.
    public var responseURI: String
    /// The HTTPS URL where you serve ``Verifier/requestObject(for:walletPostBody:)``.
    /// Required with a request signer; leave it `nil` without one.
    public var requestURI: String?
    /// Your Client Identifier with its prefix. `nil`: `x509_hash:` and the
    /// hash of the signer's certificate, or without a signer `redirect_uri:`
    /// and the response URI. Holder proofs are bound to exactly this string.
    public var clientID: String?
    /// Whether the wallet must encrypt its response (`direct_post.jwt`). The
    /// key is made for this request and kept in the transaction.
    public var encryptResponse: Bool
    /// Lets the wallet fetch the request object with POST and send a nonce
    /// of its own, which is then signed into the request.
    public var requestURIPost: Bool
    /// DCQL query as JSON text. `nil`: the query that asks for exactly what
    /// the policy needs, from the issuers of your trust packs.
    public var dcqlQuery: String?
    /// Whether the query made for the policy names the certificate
    /// authorities of the trusted issuers (`trusted_authorities`), where your
    /// trust packs register them by certificate. Ignored with `dcqlQuery`.
    public var trustedAuthorities: Bool
    /// `nil`: 24 random bytes from the operating system.
    public var nonce: String?
    /// `nil`: 24 random bytes from the operating system.
    public var state: String?
    /// How long the wallet may take to answer. `nil`: five minutes.
    public var lifetime: TimeInterval?

    public init(
        responseURI: String,
        requestURI: String? = nil,
        clientID: String? = nil,
        encryptResponse: Bool = true,
        requestURIPost: Bool = false,
        dcqlQuery: String? = nil,
        trustedAuthorities: Bool = true,
        nonce: String? = nil,
        state: String? = nil,
        lifetime: TimeInterval? = nil
    ) {
        self.responseURI = responseURI
        self.requestURI = requestURI
        self.clientID = clientID
        self.encryptResponse = encryptResponse
        self.requestURIPost = requestURIPost
        self.dcqlQuery = dcqlQuery
        self.trustedAuthorities = trustedAuthorities
        self.nonce = nonce
        self.state = state
        self.lifetime = lifetime
    }
}

/// One presentation request and what is needed to check its answer.
///
/// Store ``json`` between the request and the response, on your side only,
/// and do not log it: it holds the nonce and the private key that decrypts
/// the response. A transaction answers one response. `verifyResponse`
/// uses it up (unless the response did not belong to it: another state, or
/// not decryptable) and drops the private key from it: store it again, so
/// that the same response is rejected when it arrives a second time.
public struct Transaction: Sendable, Hashable, CustomStringConvertible, CustomDebugStringConvertible {
    /// The transaction in the form you store.
    public let json: String
    public let clientID: String
    public let responseURI: String
    public let nonce: String
    public let state: String?
    /// The DCQL query of the request, as JSON text.
    public let dcqlQuery: String
    /// After this time a response is no longer accepted.
    public let expiresAt: Date
    /// Whether a response to this transaction was already evaluated.
    public let isUsed: Bool
    /// The parameters of the authorization request, as a JSON object.
    public let requestParameters: String
    /// Where you serve the signed request object, if the request is signed.
    public let requestURI: String?
    /// Whether the wallet is asked to encrypt its response.
    public let isResponseEncrypted: Bool
    /// The `kid` a wallet puts into the header of its encrypted response.
    /// Only needed to find the transaction of a response when several
    /// requests share one response URI.
    public let responseKeyID: String?

    public var description: String { "Transaction(clientID: \(clientID), expiresAt: \(expiresAt), isUsed: \(isUsed))" }
    public var debugDescription: String { description }

    init(_ ffi: FfiTransaction) {
        json = ffi.json
        clientID = ffi.clientId
        responseURI = ffi.responseUri
        nonce = ffi.nonce
        state = ffi.state
        dcqlQuery = ffi.dcqlQuery
        expiresAt = Mapping.date(ffi.expiresAt)
        isUsed = ffi.used
        requestParameters = ffi.requestParameters
        requestURI = ffi.requestUri
        isResponseEncrypted = ffi.responseEncrypted
        responseKeyID = ffi.responseKeyId
    }

    /// Reads a transaction you stored.
    public init(json: String) throws {
        do {
            self.init(try readTransaction(json: json))
        } catch {
            throw Mapping.error(error)
        }
    }

    /// The request as a URL to show the wallet, for example as a QR code.
    ///
    /// With a ``requestURI`` the URL only names it and your client
    /// identifier; the wallet fetches the signed request from there. If the
    /// wallet may fetch it with POST, the URL also says which formats and
    /// algorithms you take (`client_metadata`, without the response
    /// encryption key), which makes it about 600 characters long. Without a
    /// request URI, the whole request is in the URL, unsigned.
    ///
    /// - Parameter endpoint: The start of the URL: `openid4vp://`,
    ///   `haip-vp://`, or a wallet's HTTPS authorization endpoint.
    public func requestURL(endpoint: String = "openid4vp://") throws -> String {
        do {
            return try VCheckLibBindings.requestUrl(transaction: json, endpoint: endpoint)
        } catch {
            throw Mapping.error(error)
        }
    }
}

/// What the wallet posted to your response URI.
public enum PresentationResponse: Sendable, Hashable {
    /// The body of the POST, `application/x-www-form-urlencoded`.
    case form(String)
    /// The same parameters as a JSON object.
    case json(String)

    var ffi: FfiResponseInput {
        switch self {
        case .form(let body): .form(body: body)
        case .json(let text): .json(text: text)
        }
    }
}

/// One presentation of a response.
public struct PresentedCredential: Sendable, Hashable {
    /// The credential query of the request it answers.
    public let queryID: String
    /// Position among the presentations for that query.
    public let index: Int
    /// Whether it is what the query asked for.
    public let queryState: CheckState
    public let queryCode: ReasonCode
    public let queryDetail: String?
    /// The `verify` report of the presentation.
    public let report: VerificationReport
}

/// The outcome of `verifyResponse`.
public struct ResponseReport: Sendable, Hashable {
    public let schemaVersion: Int
    /// ``Verdict/accepted`` only when every presented credential was accepted
    /// and the request is answered in full.
    public let verdict: Verdict
    /// Why the verdict is what it is.
    public let code: ReasonCode
    /// Developer-facing English explanation. Never contains claim values.
    public let detail: String?
    public let policyID: String
    public let policyVersion: Int
    public let credentials: [PresentedCredential]
    public let verifiedAt: Date
    public let coreVersion: String
    /// The same report as schema-versioned JSON.
    public let json: String

    init(_ ffi: FfiResponseReport) throws {
        schemaVersion = Int(ffi.schemaVersion)
        verdict = try Mapping.known(ffi.verdict, Verdict.self)
        code = ReasonCode(rawValue: ffi.code)
        detail = ffi.detail
        policyID = ffi.policyId
        policyVersion = Int(ffi.policyVersion)
        credentials = try ffi.credentials.map {
            PresentedCredential(
                queryID: $0.queryId,
                index: Int($0.index),
                queryState: try Mapping.known($0.queryState, CheckState.self),
                queryCode: ReasonCode(rawValue: $0.queryCode),
                queryDetail: $0.queryDetail,
                report: try Mapping.report($0.report))
        }
        verifiedAt = Mapping.date(ffi.verifiedAt)
        coreVersion = ffi.coreVersion
        json = ffi.json
    }
}

extension Verifier {
    /// Starts an OpenID4VP transaction: fixes the nonce, the state and the
    /// DCQL query of one request.
    ///
    /// Show the wallet ``Transaction/requestURL(endpoint:)`` and store
    /// ``Transaction/json`` until the response arrives.
    public func startPresentation(policy: Policy, request: PresentationRequest) throws -> Transaction {
        var lifetime: UInt32?
        if let seconds = request.lifetime {
            guard seconds.isFinite, seconds >= 1, seconds <= Double(UInt32.max) else {
                throw VerifierError.invalidRequest("lifetime is out of range")
            }
            lifetime = UInt32(seconds.rounded(.down))
        }
        do {
            return Transaction(
                try ffi.startPresentation(
                    policy: try Self.ffiPolicy(policy),
                    request: FfiPresentationRequest(
                        responseUri: request.responseURI,
                        requestUri: request.requestURI,
                        clientId: request.clientID,
                        encryptResponse: request.encryptResponse,
                        requestUriPost: request.requestURIPost,
                        dcqlQuery: request.dcqlQuery,
                        trustedAuthorities: request.trustedAuthorities,
                        nonce: request.nonce,
                        state: request.state,
                        lifetimeSecs: lifetime)))
        } catch {
            throw Mapping.error(error)
        }
    }

    /// The signed request object of `transaction`. Serve it at
    /// ``Transaction/requestURI`` with the content type
    /// `application/oauth-authz-req+jwt`.
    ///
    /// - Parameter walletPostBody: The form body of the wallet's POST, when
    ///   the request allows POST (``PresentationRequest/requestURIPost``).
    ///   `nil` for a GET.
    public func requestObject(for transaction: Transaction, walletPostBody: String? = nil) throws -> String {
        do {
            return try ffi.requestObject(transactionJson: transaction.json, walletPostBody: walletPostBody)
        } catch {
            throw Mapping.error(error)
        }
    }

    /// Decides whether `response` answers `transaction` and satisfies `policy`.
    ///
    /// An encrypted response is decrypted with the key in the transaction.
    /// Every presentation must be bound to the nonce and client identifier of
    /// the transaction, match its query, and be accepted by the policy.
    /// `transaction` is replaced by its state afterwards, used up unless the
    /// response did not belong to it: store it again before you act on the
    /// verdict. `context.presentation` is ignored.
    ///
    /// - Parameter resolver: Fetches the status lists that `context` does not
    ///   hold. Without one nothing is fetched.
    public func verifyResponse(
        _ response: PresentationResponse,
        transaction: inout Transaction,
        policy: Policy,
        context: VerifyContext = VerifyContext(),
        resolver: (any ResourceResolver)? = nil
    ) async throws -> ResponseReport {
        try Task.checkCancellation()
        var context = context
        let stored = transaction
        if let resolver {
            let urls = try await Task.detached(priority: Task.currentPriority) { [context] in
                try requiredResources(forResponse: response, transaction: stored, context: context)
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
            // Nothing was decided yet: a cancelled call leaves the transaction unused.
            try Task.checkCancellation()
        }
        let (result, used) = await Task.detached(priority: Task.currentPriority) { [context] in
            var copy = stored
            // `copy` is used up as soon as the core has evaluated the
            // response, even if reading the report then fails.
            let result = Result {
                try verifyResponseBlocking(response, transaction: &copy, policy: policy, context: context)
            }
            return (result, copy)
        }.value
        // Whatever happened to the report, the caller must see the used transaction.
        transaction = used
        return try result.get()
    }

    /// Synchronous form of `verifyResponse` that never fetches. Avoid calling
    /// it on the main thread.
    public func verifyResponseBlocking(
        _ response: PresentationResponse,
        transaction: inout Transaction,
        policy: Policy,
        context: VerifyContext = VerifyContext()
    ) throws -> ResponseReport {
        do {
            let outcome = try ffi.verifyResponse(
                transaction: transaction.json,
                response: response.ffi,
                policy: try Self.ffiPolicy(policy),
                context: try ffiContext(context))
            transaction = Transaction(outcome.transaction)
            return try ResponseReport(outcome.report)
        } catch {
            throw Mapping.error(error)
        }
    }

    /// URLs of the status lists `verifyResponse` needs that `context` does
    /// not hold yet. Does not use up the transaction.
    public func requiredResources(
        forResponse response: PresentationResponse,
        transaction: Transaction,
        context: VerifyContext = VerifyContext()
    ) throws -> [String] {
        do {
            return try ffi.responseRequiredResources(
                transaction: transaction.json, response: response.ffi, context: try ffiContext(context))
        } catch {
            throw Mapping.error(error)
        }
    }
}
