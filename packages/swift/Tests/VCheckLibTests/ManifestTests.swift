import Foundation
import VCheckLib
import XCTest

/// Runs the manifest shared with the Rust SDK and the CLI. Passing here
/// means Swift reports the same verdicts, checks and claims as Rust for the
/// same input at the same time.
final class ManifestTests: XCTestCase {
    static let root = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()  // VCheckLibTests
        .deletingLastPathComponent()  // Tests
        .deletingLastPathComponent()  // swift
        .deletingLastPathComponent()  // packages
        .deletingLastPathComponent()  // repository root
        .appendingPathComponent("test-vectors")

    struct Manifest: Decodable {
        let nowUnix: Int64
        let cases: [Case]
        let trustPackErrors: [PackError]
    }

    struct PackError: Decodable {
        let id: String
        let file: String
        let keys: [String]
        let minVersion: UInt64?
    }

    struct Pack: Decodable {
        let file: String
        let keys: [String]
        let minVersion: UInt64?
    }

    struct PolicySpec: Decodable {
        let id: String
        let institution: String?
        let allowStatic: Bool?
        let statusMaxAge: Double?
    }

    struct ResourceSpec: Decodable {
        let url: String
        let file: String
        let age: Double
    }

    struct Case: Decodable {
        let id: String
        let file: String
        let encoding: String
        let knownKeys: [String]?
        let trustRoots: [String]?
        let presentation: Presentation?
        let operation: String?
        let policy: PolicySpec?
        let trustPacks: [Pack]?
        let localTrust: [String]?
        let resources: [ResourceSpec]?
        let humanCheckConfirmed: Bool?
        let expect: Expect
    }

    struct Presentation: Decodable {
        let nonce: String?
        let audience: String?
        let maxAge: Double?
        let sessionTranscript: String?
    }

    struct Expect: Decodable {
        let verdict: String
        let format: String?
        let issuerId: String?
        let issuerNameSource: String?
        let keySource: String?
        let credentialTypes: [String]?
        let checks: [String: [String]]?
        let claims: [String: JSONValue]?
        let absentClaims: [String]?
        let claimIntegrity: String?
        let claimCount: Int?
        let embedded: Int?
        let embeddedFormats: [String]?
        let embeddedIssuerSignature: [[String]]?
        let policyId: String?
        let issuerName: String?
        let attributes: [String: JSONValue]?
        let absentAttributes: [String]?
        let requiredResources: [String]?
    }

    static func text(_ file: String) throws -> String {
        try String(contentsOf: root.appendingPathComponent(file), encoding: .utf8)
    }

    static func data(_ file: String) throws -> Data {
        try Data(contentsOf: root.appendingPathComponent(file))
    }

    static func trustPacks(_ testCase: Case) throws -> [TrustPack] {
        try (testCase.trustPacks ?? []).map {
            TrustPack.signed(try data($0.file), signerKeys: try $0.keys.map(text), minimumVersion: $0.minVersion)
        } + (testCase.localTrust ?? []).map { TrustPack.local(json: try text($0)) }
    }

    static func policy(_ spec: PolicySpec) -> Policy {
        var policy: Policy =
            switch spec.id {
            case "student.institution": .studentInstitution(spec.institution ?? "")
            case "student.person": .studentPerson
            default: .studentEligibility
            }
        if spec.allowStatic == true { policy = policy.allowingStaticCredential() }
        policy.statusMaxAge = spec.statusMaxAge
        return policy
    }

    func loadManifest() throws -> Manifest {
        let data = try Data(contentsOf: Self.root.appendingPathComponent("manifest.json"))
        return try JSONDecoder().decode(Manifest.self, from: data)
    }

    func testManifestCases() async throws {
        let manifest = try loadManifest()
        XCTAssertGreaterThanOrEqual(manifest.cases.count, 50)
        let now = Date(timeIntervalSince1970: TimeInterval(manifest.nowUnix))

        // OpenID4VP responses are run by OpenID4VPTests.
        for testCase in manifest.cases where testCase.operation != "response" {
            let id = testCase.id
            let keys = try (testCase.knownKeys ?? []).map {
                KnownKey.jwk(try String(contentsOf: Self.root.appendingPathComponent($0), encoding: .utf8))
            }
            let anchors = try (testCase.trustRoots ?? []).map {
                TrustAnchor.certificate(try Data(contentsOf: Self.root.appendingPathComponent($0)))
            }
            let verifying = testCase.operation == "verify"
            let verifier = try Verifier(
                knownKeys: keys, trustAnchors: anchors, trustPacks: try Self.trustPacks(testCase), clock: .fixed(now))
            let data = try Data(contentsOf: Self.root.appendingPathComponent(testCase.file))
            let input: CredentialInput =
                testCase.encoding == "text" ? .text(String(decoding: data, as: UTF8.self)) : .data(data)
            let context = try testCase.presentation.map {
                PresentationContext(
                    nonce: $0.nonce,
                    audience: $0.audience,
                    maxAge: $0.maxAge,
                    sessionTranscript: try $0.sessionTranscript.map {
                        try Data(contentsOf: Self.root.appendingPathComponent($0))
                    })
            }
            let expect = testCase.expect
            let report: VerificationReport
            if verifying, let spec = testCase.policy {
                let verifyContext = VerifyContext(
                    presentation: context,
                    resources: try (testCase.resources ?? []).map {
                        Resource(url: $0.url, data: try Self.data($0.file), fetchedAt: now.addingTimeInterval(-$0.age))
                    },
                    humanCheckConfirmed: testCase.humanCheckConfirmed ?? false)
                if let urls = expect.requiredResources {
                    XCTAssertEqual(try verifier.requiredResources(for: input, context: verifyContext), urls, id)
                }
                report = try await verifier.verify(input, policy: Self.policy(spec), context: verifyContext)
                XCTAssertEqual(report.policyID, expect.policyId ?? spec.id, id)
                XCTAssertNotEqual(report.verdict, .inspected, id)
                if report.verdict == .accepted {
                    for check in [CheckID.issuerSignature, .disclosedClaimsIntegrity, .timeValidity, .issuerTrust, .profileMatch] {
                        XCTAssertEqual(report.check(check).state, .passed, "\(id) \(check)")
                    }
                    XCTAssertEqual(report.issuer?.nameSource, .trustedRegistry, id)
                }
                if report.check(.issuerTrust).state != .passed { XCTAssertTrue(report.attributes.isEmpty, id) }
            } else {
                report = try await verifier.inspect(input, expecting: context)
                XCTAssertNotEqual(report.verdict, .accepted, id)
                XCTAssertNotEqual(report.verdict, .incomplete, id)
                XCTAssertTrue(report.attributes.isEmpty, id)
            }
            if let name = expect.issuerName { XCTAssertEqual(report.issuer?.displayName, name, id) }
            if let attributes = expect.attributes {
                if attributes.isEmpty { XCTAssertTrue(report.attributes.isEmpty, id) }
                for (name, value) in attributes {
                    XCTAssertEqual(report.attributes.first { $0.id == name }?.value, value, "\(id) \(name)")
                }
            }
            for name in expect.absentAttributes ?? [] {
                XCTAssertNil(report.attributes.first { $0.id == name }, "\(id) \(name)")
            }

            XCTAssertEqual(report.verdict.rawValue, expect.verdict, id)
            XCTAssertEqual(report.checks.map(\.id), CheckID.allCases, id)
            XCTAssertEqual(report.verifiedAt, now, id)
            if let format = expect.format { XCTAssertEqual(report.format, format, id) }
            if let issuer = expect.issuerId { XCTAssertEqual(report.issuer?.id, issuer, id) }
            if let source = expect.issuerNameSource {
                XCTAssertEqual(report.issuer?.nameSource.rawValue, source, id)
            }
            if let source = expect.keySource {
                XCTAssertEqual(report.signature.keySource?.rawValue, source, id)
            }
            if let types = expect.credentialTypes { XCTAssertEqual(report.credentialTypes, types, id) }
            for (checkID, expected) in expect.checks ?? [:] {
                let check = report.check(try XCTUnwrap(CheckID(rawValue: checkID), id))
                XCTAssertEqual([check.state.rawValue, check.code.rawValue], expected, "\(id) \(checkID)")
                XCTAssertTrue(ReasonCode.allKnown.contains(check.code), "\(id) \(check.code)")
            }
            for (name, value) in expect.claims ?? [:] {
                XCTAssertEqual(report.claims.first { $0.id == name }?.value, value, "\(id) \(name)")
            }
            for name in expect.absentClaims ?? [] {
                XCTAssertNil(report.claims.first { $0.id == name }, "\(id) \(name)")
            }
            if let integrity = expect.claimIntegrity {
                XCTAssertFalse(report.claims.isEmpty, id)
                XCTAssertTrue(report.claims.allSatisfy { $0.integrity.rawValue == integrity }, id)
            }
            if let count = expect.claimCount { XCTAssertEqual(report.claims.count, count, id) }
            if let count = expect.embedded { XCTAssertEqual(report.embedded.count, count, id) }
            for (index, format) in (expect.embeddedFormats ?? []).enumerated() {
                XCTAssertEqual(report.embedded[index].format, format, id)
            }
            for (index, expected) in (expect.embeddedIssuerSignature ?? []).enumerated() {
                let check = report.embedded[index].check(.issuerSignature)
                XCTAssertEqual([check.state.rawValue, check.code.rawValue], expected, id)
            }
            if report.check(.format).state != .passed { XCTAssertTrue(report.claims.isEmpty, id) }
            let anyFailed = report.checks.contains { $0.state == .failed }
            if anyFailed { XCTAssertEqual(report.verdict, .rejected, id) }
            if report.verdict == .inspected { XCTAssertFalse(anyFailed, id) }
        }
    }

    func testQuickstart() async throws {
        let credential = try String(
            contentsOf: Self.root.appendingPathComponent("fixtures/student-id-x5c.sdjwt"), encoding: .utf8)
        let verifier = try Verifier(clock: .fixed(Date(timeIntervalSince1970: 1_798_243_200)))
        let report = try await verifier.inspect(.text(credential))

        XCTAssertEqual(report.verdict, .inspected)
        XCTAssertEqual(report.format, "dc+sd-jwt")
        XCTAssertEqual(report.check(.issuerSignature).state, .passed)
        XCTAssertEqual(report.check(.issuerSignature).code, .signatureValid)
        XCTAssertEqual(report.check(.issuerTrust).code, .trustNotEvaluated)
        XCTAssertEqual(report.signature.keySource, .embeddedCertificate)
        XCTAssertEqual(report.claims.first { $0.id == "student_eligibility" }?.value, .bool(true))

        let json = try JSONDecoder().decode(JSONValue.self, from: Data(report.json.utf8))
        XCTAssertEqual(json["verdict"], .string("inspected"))
        XCTAssertEqual(json["schemaVersion"], .integer(Int64(VCheckLibInfo.reportSchemaVersion)))
    }

    func testProblemsWithACredentialAreReportsNotErrors() async throws {
        let verifier = try Verifier.offline()
        let garbage = try await verifier.inspect(.text("not a credential"))
        XCTAssertEqual(garbage.verdict, .unsupported)
        XCTAssertEqual(garbage.check(.format).code, .formatUnrecognized)
        let empty = try verifier.inspectBlocking(.data(Data()))
        XCTAssertEqual(empty.verdict, .rejected)
        let wrongFamily = try await verifier.inspect(.text("{\"a\":1}"), as: .mdoc)
        XCTAssertNotEqual(wrongFamily.verdict, .inspected)
    }

    func testConfigurationErrors() throws {
        XCTAssertThrowsError(try Verifier(knownKeys: [.jwk("{}")])) { error in
            guard case VerifierError.invalidKey = error else { return XCTFail("\(error)") }
        }
        for skew in [86_400, -1, .infinity, .nan] as [TimeInterval] {
            XCTAssertThrowsError(try Verifier(clockSkew: skew)) { error in
                guard case VerifierError.configuration = error else { return XCTFail("\(error)") }
            }
        }
        XCTAssertThrowsError(try Verifier(clock: .fixed(Date(timeIntervalSince1970: .infinity)))) { error in
            guard case VerifierError.configuration = error else { return XCTFail("\(error)") }
        }
        XCTAssertThrowsError(try Verifier(trustAnchors: [.certificate(Data("nope".utf8))])) { error in
            guard case VerifierError.invalidTrustAnchor = error else { return XCTFail("\(error)") }
        }
        let verifier = try Verifier()
        for context in [
            PresentationContext(sessionTranscript: Data([0xa0])), PresentationContext(maxAge: .infinity),
        ] {
            XCTAssertThrowsError(try verifier.inspectBlocking(.text("x"), expecting: context)) { error in
                guard case VerifierError.invalidPresentationContext = error else { return XCTFail("\(error)") }
            }
        }
        XCTAssertNoThrow(try Verifier(clockSkew: 0.5))
        XCTAssertEqual(
            try JSONDecoder().decode(JSONValue.self, from: Data("18446744073709551615".utf8)),
            .unsignedInteger(.max))
        var limits = Limits.default
        XCTAssertEqual(limits.maxDepth, 32)
        limits.maxInputBytes = 8
        let strict = try Verifier(limits: limits)
        let report = try strict.inspectBlocking(.text("a.very.long.input.value"))
        XCTAssertEqual(report.check(.format).code, .inputTooLarge)
        XCTAssertTrue(VCheckLibInfo.enabledFormats.contains("mdoc"))
        XCTAssertFalse(VCheckLibInfo.coreVersion.isEmpty)
    }

    func testKnownKeysCanBeScopedToAnIssuer() async throws {
        let jwks = try String(contentsOf: Self.root.appendingPathComponent("keys/issuer-jwks.json"), encoding: .utf8)
        let credential = try String(
            contentsOf: Self.root.appendingPathComponent("fixtures/student-id.sdjwt"), encoding: .utf8)
        let now = VerificationClock.fixed(Date(timeIntervalSince1970: 1_798_243_200))

        let right = try Verifier(knownKeys: [.jwk(jwks, issuer: "https://issuer.example.edu")], clock: now)
        let accepted = try await right.inspect(.text(credential))
        XCTAssertEqual(accepted.check(.issuerSignature).code, .signatureValid)

        let wrong = try Verifier(knownKeys: [.jwk(jwks, issuer: "https://other-issuer.example")], clock: now)
        let refused = try await wrong.inspect(.text(credential))
        XCTAssertEqual(refused.check(.issuerSignature).state, .unknown)
        XCTAssertEqual(refused.check(.issuerSignature).code, .keyNotAvailable)
    }

    func testCancellation() async throws {
        let verifier = try Verifier.offline()
        let task = Task { try await verifier.inspect(.text("x")) }
        task.cancel()
        do {
            _ = try await task.value
        } catch is CancellationError {
            return
        }
        // The task may have finished before the cancellation was observed.
    }
}
