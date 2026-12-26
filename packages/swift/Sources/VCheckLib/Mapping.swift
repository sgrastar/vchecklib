import Foundation
internal import VCheckLibBindings

/// Conversions between the generated FFI types and the public Swift API.
enum Mapping {
    static func error(_ error: Error) -> VerifierError {
        switch error {
        case let error as VerifierError: error
        case FfiError.Configuration(let message): .configuration(message)
        case FfiError.InvalidKey(let message): .invalidKey(message)
        case FfiError.InvalidTrustAnchor(let message): .invalidTrustAnchor(message)
        case FfiError.InvalidPresentationContext(let message): .invalidPresentationContext(message)
        case FfiError.InvalidTrustPack(let message): .invalidTrustPack(message)
        case FfiError.InvalidPolicy(let message): .invalidPolicy(message)
        case FfiError.InvalidRequest(let message): .invalidRequest(message)
        default: .internal(String(describing: error))
        }
    }

    static func ffiLimits(_ limits: Limits) throws -> FfiLimits {
        func narrow(_ value: Int, _ name: String) throws -> UInt32 {
            guard let narrowed = UInt32(exactly: value) else {
                throw VerifierError.configuration("\(name) is out of range")
            }
            return narrowed
        }
        guard limits.maxInputBytes >= 0 else {
            throw VerifierError.configuration("maxInputBytes is out of range")
        }
        guard limits.maxStatusListBytes >= 0 else {
            throw VerifierError.configuration("maxStatusListBytes is out of range")
        }
        return FfiLimits(
            maxInputBytes: UInt64(limits.maxInputBytes),
            maxDepth: try narrow(limits.maxDepth, "maxDepth"),
            maxDisclosures: try narrow(limits.maxDisclosures, "maxDisclosures"),
            maxCborItems: try narrow(limits.maxCBORItems, "maxCBORItems"),
            maxCertificates: try narrow(limits.maxCertificates, "maxCertificates"),
            maxEmbeddedCredentials: try narrow(limits.maxEmbeddedCredentials, "maxEmbeddedCredentials"),
            maxStatusListBytes: UInt64(limits.maxStatusListBytes)
        )
    }

    static func ffiInput(_ input: CredentialInput) -> FfiInput {
        switch input {
        case .text(let text): .text(text: text)
        case .data(let data): .bytes(bytes: data)
        }
    }

    static func ffiFormat(_ format: FormatHint) -> FfiFormatHint {
        switch format {
        case .sdJwt: .sdJwt
        case .jwt: .jwt
        case .w3cJson: .w3cJson
        case .mdoc: .mdoc
        }
    }

    static func ffiPresentation(_ presentation: PresentationContext) throws -> FfiPresentationContext {
        var maxAge: UInt32?
        if let age = presentation.maxAge {
            guard age.isFinite, age >= 0, age <= Double(UInt32.max) else {
                throw VerifierError.invalidPresentationContext("maxAge is out of range")
            }
            maxAge = UInt32(age.rounded(.down))
        }
        return FfiPresentationContext(
            nonce: presentation.nonce,
            audience: presentation.audience,
            maxAgeSecs: maxAge,
            sessionTranscript: presentation.sessionTranscript
        )
    }

    /// Whole Unix seconds of a date, refusing values that do not fit.
    static func unixSeconds(_ date: Date, _ name: String) throws -> Int64 {
        guard let seconds = Int64(exactly: date.timeIntervalSince1970.rounded(.down)) else {
            throw VerifierError.invalidPolicy("\(name) is out of range")
        }
        return seconds
    }

    static func trustPackInfo(_ ffi: FfiTrustPackInfo) -> TrustPackInfo {
        TrustPackInfo(
            packID: ffi.packId,
            version: ffi.version,
            issuedAt: date(ffi.issuedAt),
            expiresAt: ffi.expiresAt.map(date),
            source: ffi.source,
            signerFingerprint: ffi.signerFingerprint
        )
    }

    /// The core and this package ship together, so an unknown name means the
    /// two are out of step; surfacing that beats guessing a meaning.
    static func known<T: RawRepresentable>(_ raw: String, _ type: T.Type) throws -> T
    where T.RawValue == String {
        guard let value = T(rawValue: raw) else {
            throw VerifierError.internal("the core reported an unknown \(type) \"\(raw)\"")
        }
        return value
    }

    static func date(_ unixSeconds: Int64) -> Date {
        Date(timeIntervalSince1970: TimeInterval(unixSeconds))
    }

    static func report(_ ffi: FfiReport) throws -> VerificationReport {
        let decoder = JSONDecoder()
        return VerificationReport(
            schemaVersion: Int(ffi.schemaVersion),
            verdict: try known(ffi.verdict, Verdict.self),
            format: ffi.format,
            formatProfile: ffi.formatProfile,
            policyID: ffi.policyId,
            policyVersion: Int(ffi.policyVersion),
            issuer: try ffi.issuer.map {
                Issuer(id: $0.id, displayName: $0.displayName, nameSource: try known($0.nameSource, NameSource.self))
            },
            credentialTypes: ffi.credentialTypes,
            signature: SignatureInfo(
                algorithm: ffi.signature.algorithm,
                keySource: try ffi.signature.keySource.map { try known($0, KeySource.self) },
                keyID: ffi.signature.keyId,
                certificate: ffi.signature.certificate.map {
                    CertificateInfo(
                        subject: $0.subject,
                        issuer: $0.issuer,
                        notBefore: date($0.notBefore),
                        notAfter: date($0.notAfter),
                        serialHex: $0.serialHex,
                        chainValidated: $0.chainValidated
                    )
                }
            ),
            validity: Validity(
                issuedAt: ffi.validity.issuedAt.map(date),
                notBefore: ffi.validity.notBefore.map(date),
                expiresAt: ffi.validity.expiresAt.map(date)
            ),
            checks: try ffi.checks.map {
                Check(
                    id: try known($0.id, CheckID.self),
                    state: try known($0.state, CheckState.self),
                    code: ReasonCode(rawValue: $0.code),
                    detail: $0.detail
                )
            },
            claims: try ffi.claims.map {
                guard let value = try? decoder.decode(JSONValue.self, from: Data($0.valueJson.utf8)) else {
                    throw VerifierError.internal("the core reported an undecodable value for claim \($0.id)")
                }
                return Claim(
                    id: $0.id,
                    value: value,
                    disclosed: $0.disclosed,
                    selectivelyDisclosed: $0.selectivelyDisclosed,
                    integrity: try known($0.integrity, ClaimIntegrity.self)
                )
            },
            attributes: try ffi.attributes.map {
                guard let value = try? decoder.decode(JSONValue.self, from: Data($0.valueJson.utf8)) else {
                    throw VerifierError.internal("the core reported an undecodable value for attribute \($0.id)")
                }
                return Attribute(id: $0.id, value: value, claim: $0.claim)
            },
            embedded: try ffi.embedded.map(report),
            verifiedAt: date(ffi.verifiedAt),
            coreVersion: ffi.coreVersion,
            json: ffi.json
        )
    }
}
