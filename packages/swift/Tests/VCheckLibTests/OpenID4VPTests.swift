import Foundation
import VCheckLib
import XCTest

final class OpenID4VPTests: XCTestCase {
    static let now = Date(timeIntervalSince1970: 1_798_243_200)

    struct Manifest: Decodable {
        let nowUnix: Int64
        let cases: [Case]
    }

    struct Case: Decodable {
        let id: String
        let file: String
        let operation: String?
        let transaction: String?
        let policy: ManifestTests.PolicySpec?
        let trustPacks: [ManifestTests.Pack]?
        let localTrust: [String]?
        let resources: [ManifestTests.ResourceSpec]?
        let humanCheckConfirmed: Bool?
        let expect: Expect
    }

    struct Expect: Decodable {
        let verdict: String
        let code: String?
        let credentials: [Credential]?
        let transactionUsed: Bool?
        let requiredResources: [String]?
    }

    struct Credential: Decodable {
        let queryId: String
        let index: Int
        let verdict: String
        let query: String?
        let claimIds: [String]?
        let checks: [String: [String]]
    }

    static func response(_ file: String) throws -> PresentationResponse {
        let body = try ManifestTests.text(file)
        return body.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{") ? .json(body) : .form(body)
    }

    /// The same response cases as the Rust and CLI tests.
    func testManifestResponses() async throws {
        let data = try Data(contentsOf: ManifestTests.root.appendingPathComponent("manifest.json"))
        let manifest = try JSONDecoder().decode(Manifest.self, from: data)
        let now = Date(timeIntervalSince1970: TimeInterval(manifest.nowUnix))
        let cases = manifest.cases.filter { $0.operation == "response" }
        XCTAssertGreaterThanOrEqual(cases.count, 30)

        for testCase in cases {
            let id = testCase.id
            let packs = try (testCase.trustPacks ?? []).map {
                TrustPack.signed(
                    try ManifestTests.data($0.file), signerKeys: try $0.keys.map(ManifestTests.text),
                    minimumVersion: $0.minVersion)
            } + (testCase.localTrust ?? []).map { TrustPack.local(json: try ManifestTests.text($0)) }
            let verifier = try Verifier(trustPacks: packs, clock: .fixed(now))
            var transaction = try Transaction(json: try ManifestTests.text(try XCTUnwrap(testCase.transaction)))
            let wasUsed = transaction.isUsed
            let response = try Self.response(testCase.file)
            let context = VerifyContext(
                resources: try (testCase.resources ?? []).map {
                    Resource(url: $0.url, data: try ManifestTests.data($0.file), fetchedAt: now.addingTimeInterval(-$0.age))
                },
                humanCheckConfirmed: testCase.humanCheckConfirmed ?? false)
            let policy = ManifestTests.policy(try XCTUnwrap(testCase.policy))
            if let urls = testCase.expect.requiredResources {
                let needed = try verifier.requiredResources(
                    forResponse: response, transaction: transaction, context: context)
                XCTAssertEqual(needed, urls, id)
                XCTAssertEqual(transaction.isUsed, wasUsed, id)
            }
            let report = try await verifier.verifyResponse(
                response, transaction: &transaction, policy: policy, context: context)
            XCTAssertEqual(report.verdict.rawValue, testCase.expect.verdict, id)
            XCTAssertEqual(report.code.rawValue, testCase.expect.code, id)
            XCTAssertEqual(transaction.isUsed, testCase.expect.transactionUsed, id)
            XCTAssertTrue(ReasonCode.allKnown.contains(report.code), id)
            let expected = testCase.expect.credentials ?? []
            XCTAssertEqual(report.credentials.count, expected.count, id)
            for (got, want) in zip(report.credentials, expected) {
                XCTAssertEqual(got.queryID, want.queryId, id)
                XCTAssertEqual(got.index, want.index, id)
                XCTAssertEqual(got.report.verdict.rawValue, want.verdict, id)
                if let query = want.query {
                    XCTAssertEqual(got.queryCode.rawValue, query, id)
                }
                if let claimIDs = want.claimIds {
                    XCTAssertEqual(got.report.claims.map(\.id), claimIDs, id)
                }
                for (checkID, pair) in want.checks {
                    let check = try XCTUnwrap(got.report.checks.first { $0.id.rawValue == checkID }, id)
                    XCTAssertEqual(check.state.rawValue, pair[0], "\(id) \(checkID)")
                    XCTAssertEqual(check.code.rawValue, pair[1], "\(id) \(checkID)")
                }
            }
            XCTAssertFalse(report.json.contains(transaction.nonce), id)
            // The stored transaction refuses the same response again.
            if transaction.isUsed {
                var stored = try Transaction(json: transaction.json)
                let again = try verifier.verifyResponseBlocking(
                    response, transaction: &stored, policy: policy, context: context)
                XCTAssertEqual(again.code, .transactionAlreadyUsed, id)
                XCTAssertEqual(again.verdict, .rejected, id)
            }
        }
    }

    /// The quickstart: request, store, verify once.
    func testRequestAndResponse() async throws {
        // The fixture answered below is not encrypted.
        let request = PresentationRequest(
            responseURI: "https://verifier.example.org/response", encryptResponse: false)
        let earlier = try Verifier(
            trustPacks: [try VerifyTests.studentPack()], clock: .fixed(Self.now.addingTimeInterval(-60)))

        // Fresh values for every request; the query asks only for what the policy needs.
        let first = try earlier.startPresentation(policy: .studentEligibility, request: request)
        let second = try earlier.startPresentation(policy: .studentEligibility, request: request)
        XCTAssertNotEqual(first.nonce, second.nonce)
        XCTAssertNotEqual(first.state, second.state)
        XCTAssertEqual(first.nonce.count, 48)
        XCTAssertFalse(first.isUsed)
        XCTAssertEqual(first.expiresAt, Self.now.addingTimeInterval(240))
        let golden = try JSONSerialization.jsonObject(with: try ManifestTests.data("openid4vp/query-eligibility.json"))
        let query = try JSONSerialization.jsonObject(with: Data(first.dcqlQuery.utf8))
        XCTAssertEqual(query as? NSDictionary, golden as? NSDictionary)
        XCTAssertFalse(first.dcqlQuery.contains("full_name"))
        // An issuer registered by certificate alone is named by the key
        // identifier of its authority, unless that is switched off.
        XCTAssertFalse(first.dcqlQuery.contains("trusted_authorities"))
        let pki = try Verifier(
            trustPacks: [.local(json: try ManifestTests.text("trust/pki.json"))], clock: .fixed(Self.now))
        let named = try pki.startPresentation(policy: .studentEligibility, request: request)
        let byAuthority = try JSONSerialization.jsonObject(
            with: try ManifestTests.data("openid4vp/query-authority-pki.json"))
        XCTAssertEqual(
            try JSONSerialization.jsonObject(with: Data(named.dcqlQuery.utf8)) as? NSDictionary,
            byAuthority as? NSDictionary)
        var unnamed = request
        unnamed.trustedAuthorities = false
        XCTAssertFalse(
            try pki.startPresentation(policy: .studentEligibility, request: unnamed).dcqlQuery
                .contains("trusted_authorities"))
        let url = try first.requestURL()
        XCTAssertTrue(url.hasPrefix("openid4vp://?client_id=redirect_uri%3Ahttps"))
        XCTAssertTrue(url.contains("&nonce=\(first.nonce)&"))
        XCTAssertTrue(first.requestParameters.contains("\"response_mode\":\"direct_post\""))
        XCTAssertEqual(first.clientID, "redirect_uri:https://verifier.example.org/response")
        XCTAssertFalse(first.isResponseEncrypted)
        XCTAssertNil(first.requestURI)

        // The values the fixtures were made for.
        var fixed = request
        fixed.nonce = "n-0S6_WzA2Mj-openid4vp-1"
        fixed.state = "state-7f3a9c2e4b1d8a60"
        let started = try earlier.startPresentation(policy: .studentEligibility, request: fixed)
        var transaction = try Transaction(json: started.json)
        XCTAssertEqual(transaction, started)

        let verifier = try Verifier(trustPacks: [try VerifyTests.studentPack()], clock: .fixed(Self.now))
        let response = try Self.response("openid4vp/response-sdjwt.txt")
        let report = try await verifier.verifyResponse(response, transaction: &transaction, policy: .studentEligibility)
        XCTAssertEqual(report.verdict, .accepted)
        XCTAssertEqual(report.code, .responseSatisfiesRequest)
        XCTAssertEqual(report.credentials.first?.queryCode, .dcqlMatch)
        XCTAssertEqual(report.credentials.first?.report.issuer?.displayName, "Example University (registered)")
        XCTAssertTrue(transaction.isUsed)
        XCTAssertTrue(report.json.contains("\"kind\":\"openid4vp_response\""))

        let replay = try await verifier.verifyResponse(response, transaction: &transaction, policy: .studentEligibility)
        XCTAssertEqual(replay.verdict, .rejected)
        XCTAssertEqual(replay.code, .transactionAlreadyUsed)
    }

    func testRequestErrors() throws {
        let verifier = try Verifier(trustPacks: [try VerifyTests.studentPack()], clock: .fixed(Self.now))
        func expectInvalid(_ request: PresentationRequest, policy: Policy = .studentEligibility, _ name: String) {
            XCTAssertThrowsError(try verifier.startPresentation(policy: policy, request: request), name) { error in
                guard case VerifierError.invalidRequest = error else { return XCTFail("\(name): \(error)") }
            }
        }
        let uri = "https://verifier.example.org/response"
        expectInvalid(PresentationRequest(responseURI: uri, clientID: "redirect_uri:https://other.example/cb"), "client")
        expectInvalid(PresentationRequest(responseURI: uri, nonce: "short"), "nonce")
        expectInvalid(PresentationRequest(responseURI: "http://verifier.example.org/r"), "http")
        expectInvalid(PresentationRequest(responseURI: uri, dcqlQuery: "{}"), "query")
        expectInvalid(PresentationRequest(responseURI: uri, lifetime: 0), "lifetime")
        // A request URI means a signed request, which needs a signer.
        expectInvalid(PresentationRequest(responseURI: uri, requestURI: "https://verifier.example.org/request/1"), "signer")
        // Without a trust pack there is nobody to ask for.
        XCTAssertThrowsError(
            try Verifier().startPresentation(policy: .studentEligibility, request: PresentationRequest(responseURI: uri)))
        XCTAssertThrowsError(try Transaction(json: "{}")) { error in
            guard case VerifierError.invalidRequest = error else { return XCTFail("\(error)") }
        }
    }

    /// The request HAIP wallets expect, and an encrypted answer.
    func testSignedRequestAndEncryptedResponse() async throws {
        func text(_ file: String) throws -> String {
            String(decoding: try ManifestTests.data(file), as: UTF8.self)
        }
        let signer = RequestSigner(
            privateKeyPEM: try text("keys/verifier-es256.pem"), certificateChainPEM: try text("keys/verifier-chain.pem"))
        XCTAssertFalse("\(signer)".contains("PRIVATE"))
        let verifier = try Verifier(
            trustPacks: [try VerifyTests.studentPack()], requestSigner: signer, clock: .fixed(Self.now))
        let request = PresentationRequest(
            responseURI: "https://verifier.example.org/response", requestURI: "https://verifier.example.org/request/1")
        let started = try verifier.startPresentation(policy: .studentEligibility, request: request)
        let clientID = try text("keys/verifier-client-id.txt").trimmingCharacters(in: .whitespacesAndNewlines)
        XCTAssertEqual(started.clientID, clientID)
        XCTAssertTrue(started.isResponseEncrypted)
        XCTAssertEqual(started.requestURI, "https://verifier.example.org/request/1")
        XCTAssertTrue(started.requestParameters.contains("\"response_mode\":\"direct_post.jwt\""))
        XCTAssertFalse("\(started)".contains("responseEncryptionKey"))
        let url = try started.requestURL(endpoint: "haip-vp://")
        XCTAssertTrue(url.hasPrefix("haip-vp://?client_id=x509_hash%3A"))
        XCTAssertTrue(url.hasSuffix("&request_uri=https%3A%2F%2Fverifier.example.org%2Frequest%2F1"))

        // The request object is a JWS over the parameters.
        let object = try verifier.requestObject(for: started)
        XCTAssertEqual(object.split(separator: ".").count, 3)
        let posted = try verifier.requestObject(for: started, walletPostBody: "wallet_nonce=qPmxiNFCR3QTm19POc8u")
        XCTAssertNotEqual(object.split(separator: ".")[1], posted.split(separator: ".")[1])
        // No signer, no request object.
        let plain = try Verifier(trustPacks: [try VerifyTests.studentPack()], clock: .fixed(Self.now))
        XCTAssertThrowsError(try plain.requestObject(for: started))

        // A signer wallets would turn down is refused when the verifier is made.
        let mismatched = RequestSigner(
            privateKeyPEM: try text("keys/holder-es256.pem"), certificateChainPEM: try text("keys/verifier-chain.pem"))
        XCTAssertThrowsError(try Verifier(requestSigner: mismatched)) { error in
            guard case VerifierError.configuration = error else { return XCTFail("\(error)") }
        }

        // The stored transaction of the fixtures, answered by an encrypted response.
        var transaction = try Transaction(json: try text("openid4vp/transaction-haip.json"))
        XCTAssertEqual(transaction.clientID, clientID)
        let response = try Self.response("openid4vp/response-haip-mdoc.txt")
        let report = try await verifier.verifyResponse(response, transaction: &transaction, policy: .studentEligibility)
        XCTAssertEqual(report.verdict, .accepted)
        XCTAssertEqual(report.code, .responseSatisfiesRequest)
        XCTAssertTrue(transaction.isUsed)

        // In the clear: refused.
        var again = try Transaction(json: try text("openid4vp/transaction-encrypted.json"))
        let clear = try Self.response("openid4vp/response-sdjwt.txt")
        let refused = try await verifier.verifyResponse(clear, transaction: &again, policy: .studentEligibility)
        XCTAssertEqual(refused.code, .responseNotEncrypted)
    }
}
