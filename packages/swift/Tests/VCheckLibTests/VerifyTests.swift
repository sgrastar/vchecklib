import Foundation
import VCheckLib
import XCTest

final class VerifyTests: XCTestCase {
    static let now = Date(timeIntervalSince1970: 1_798_243_200)
    static let listURL = "https://issuer.example.edu/statuslists/1"
    static let asked = PresentationContext(nonce: "n-0S6_WzA2Mj", audience: "https://verifier.example.org")

    static func studentPack(minimumVersion: UInt64? = nil) throws -> TrustPack {
        .signed(
            try ManifestTests.data("trust/students.pack.jwt"),
            signerKeys: [try ManifestTests.text("keys/pack-signer-jwk.json")],
            minimumVersion: minimumVersion)
    }

    /// The README quickstart for `verify`.
    func testQuickstart() async throws {
        let verifier = try Verifier(trustPacks: [try Self.studentPack()], clock: .fixed(Self.now))
        let credential = try ManifestTests.text("verify/student.sdjwt")
        let report = try await verifier.verify(
            .text(credential), policy: .studentEligibility, context: VerifyContext(presentation: Self.asked))
        XCTAssertEqual(report.verdict, .accepted)
        XCTAssertEqual(report.issuer?.displayName, "Example University (registered)")
        XCTAssertEqual(report.attributes.first { $0.id == "studentEligibility" }?.value, .bool(true))
        XCTAssertEqual(report.check(.issuerTrust).code, .issuerTrusted)
        XCTAssertTrue(report.json.contains("\"attributes\""))

        // `inspect` on the same verifier still decides nothing.
        let inspected = try await verifier.inspect(.text(credential))
        XCTAssertEqual(inspected.verdict, .inspected)
        XCTAssertEqual(inspected.check(.issuerTrust).state, .notRun)
    }

    func testTrustPacksThatDoNotLoad() throws {
        let manifest = try ManifestTests().loadManifest()
        XCTAssertGreaterThanOrEqual(manifest.trustPackErrors.count, 8)
        for testCase in manifest.trustPackErrors {
            let pack = TrustPack.signed(
                try ManifestTests.data(testCase.file),
                signerKeys: try testCase.keys.map(ManifestTests.text),
                minimumVersion: testCase.minVersion)
            XCTAssertThrowsError(try Verifier(trustPacks: [pack]), testCase.id) { error in
                guard case VerifierError.invalidTrustPack = error else { return XCTFail("\(testCase.id): \(error)") }
            }
        }
        XCTAssertThrowsError(try Verifier(trustPacks: [.local(json: "{}")])) { error in
            guard case VerifierError.invalidTrustPack = error else { return XCTFail("\(error)") }
        }
    }

    func testTrustPackIdentity() throws {
        let verifier = try Verifier(trustPacks: [try Self.studentPack(minimumVersion: 7)])
        let pack = try XCTUnwrap(verifier.trustPacks.first)
        XCTAssertEqual(pack.packID, "example-students")
        XCTAssertEqual(pack.version, 7)
        XCTAssertEqual(pack.signerFingerprint?.count, 43)
        XCTAssertNotNil(pack.expiresAt)
        XCTAssertTrue(try Verifier().trustPacks.isEmpty)
    }

    final class Files: ResourceResolver, @unchecked Sendable {
        private let lock = NSLock()
        private var urls: [String] = []
        let fail: Bool

        init(fail: Bool) { self.fail = fail }

        var asked: [String] { lock.withLock { urls } }

        func fetch(_ url: String) async throws -> Data {
            lock.withLock { urls.append(url) }
            if fail { throw URLError(.notConnectedToInternet) }
            return try ManifestTests.data("status/list-1.jwt")
        }
    }

    func testStatusListsAreFetchedThroughTheResolver() async throws {
        let verifier = try Verifier(trustPacks: [try Self.studentPack()], clock: .fixed(Self.now))
        let context = VerifyContext(presentation: Self.asked)
        func run(_ file: String, fail: Bool = false) async throws -> (VerificationReport, [String]) {
            let files = Files(fail: fail)
            let input = CredentialInput.text(try ManifestTests.text(file))
            let report = try await verifier.verify(
                input, policy: .studentEligibility, context: context, resolver: files)
            return (report, files.asked)
        }
        let (valid, asked) = try await run("verify/status-valid.sdjwt")
        XCTAssertEqual(valid.verdict, .accepted)
        XCTAssertEqual(valid.check(.credentialStatus).code, .statusValid)
        XCTAssertEqual(asked, [Self.listURL])

        let (revoked, _) = try await run("verify/status-revoked.sdjwt")
        XCTAssertEqual(revoked.verdict, .rejected)
        XCTAssertEqual(revoked.check(.credentialStatus).code, .statusRevoked)

        let (offline, tried) = try await run("verify/status-valid.sdjwt", fail: true)
        XCTAssertEqual(offline.verdict, .incomplete)
        XCTAssertEqual(offline.check(.credentialStatus).code, .statusResourceRequired)
        XCTAssertEqual(tried, [Self.listURL])

        // Nothing to fetch: no status reference, or one that is not https.
        for file in ["verify/student.sdjwt", "verify/status-http.sdjwt"] {
            let (_, none) = try await run(file)
            XCTAssertTrue(none.isEmpty, file)
        }
        // Without a resolver nothing is fetched at all.
        let input = CredentialInput.text(try ManifestTests.text("verify/status-valid.sdjwt"))
        let unresolved = try await verifier.verify(input, policy: .studentEligibility, context: context)
        XCTAssertEqual(unresolved.verdict, .incomplete)
    }

    func testInvalidPolicyValuesThrow() throws {
        let verifier = try Verifier(trustPacks: [try Self.studentPack()])
        var policy = Policy.studentEligibility
        policy.statusMaxAge = .infinity
        XCTAssertThrowsError(try verifier.verifyBlocking(.text("x"), policy: policy)) { error in
            guard case VerifierError.invalidPolicy = error else { return XCTFail("\(error)") }
        }
        let context = VerifyContext(resources: [
            Resource(url: Self.listURL, data: Data(), fetchedAt: Date(timeIntervalSince1970: .infinity))
        ])
        XCTAssertThrowsError(try verifier.verifyBlocking(.text("x"), policy: .studentEligibility, context: context)) {
            error in
            guard case VerifierError.invalidPolicy = error else { return XCTFail("\(error)") }
        }
        // A credential problem is a report, as with inspect.
        let report = try verifier.verifyBlocking(.text("not a credential"), policy: .studentPerson)
        XCTAssertEqual(report.verdict, .unsupported)
        XCTAssertEqual(report.policyID, "student.person")
    }
}
