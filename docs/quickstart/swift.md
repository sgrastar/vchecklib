# Swift quickstart

Requirements: iOS 15 or macOS 12, Swift 6 toolchain (Xcode 16 or later).
No Rust toolchain is needed to *use* the package.

## Add the package

In Xcode: **File > Add Package Dependencies**, enter the repository URL and
add the `VCheckLib` product. In `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/<organization>/vchecklib", from: "0.1.0")
],
targets: [
    .target(name: "App", dependencies: [.product(name: "VCheckLib", package: "vchecklib")])
]
```

> Until the first tagged release publishes a prebuilt XCFramework, build it
> once from a checkout: `scripts/build-xcframework.sh` (needs Rust and Xcode),
> then depend on `packages/swift` as a local package.

## Inspect a credential

```swift
import VCheckLib

let verifier = try Verifier()
let report = try await verifier.inspect(.text(rawCredential))   // or .data(bytes) for mdoc

switch report.verdict {
case .inspected, .rejected:
    // inspected: nothing failed. rejected: malformed input, or a check failed.
    for check in report.checks {
        print(check.id, check.state, check.code)
    }
    for claim in report.claims {
        print(claim.id, claim.value, claim.integrity)
    }
case .unsupported:
    print("cannot read this input:", report.check(.format).code)
case .accepted, .incomplete:
    break   // produced by verify, never by inspect
}
```

`inspect` runs off the calling actor, so it is safe to call from the main
actor. `inspectBlocking` is the synchronous form.

## What to show a user

`verdict == .inspected` means *"nothing failed; this is what the credential
says"*, not *"this credential is genuine and acceptable"*. Checks may still
be `.unknown`, for example the signature when no key is available.
`.rejected` means the input is malformed or a check definitely failed. In this release
`check(.issuerTrust)` is always `.notRun`. A user interface must not show a
green "verified" state on the strength of `inspect` alone. Use the individual
checks:

```swift
let signature = report.check(.issuerSignature)
if signature.state == .passed, report.signature.keySource == .callerSupplied {
    // Verified with one of the keys your app configured (scope them with `issuer:`).
}
```

## Trusting a key

```swift
let verifier = try Verifier(knownKeys: [
    .jwk(issuerJWKSetJSON, issuer: "https://issuer.example.edu")
])
```

Pass `issuer:` whenever a verifier holds keys of more than one issuer. A key
without it is tried for every credential, so `keySource == .callerSupplied`
then only means "one of my keys", not "the key of the issuer this credential
names".

## Reproducible verification and limits

```swift
let verifier = try Verifier(
    clock: .fixed(Date(timeIntervalSince1970: 1_798_243_200)),
    clockSkew: 60,
    limits: .default
)
```

## Errors

`Verifier.init` and `inspect` throw `VerifierError` only for problems that are
not about the credential: `.configuration`, `.invalidKey`, `.internal`, plus
`CancellationError`. Everything about the credential is in the report.

## Types

| Swift | Meaning |
|---|---|
| `VerificationReport` | verdict, checks, claims, issuer, signature, validity, embedded reports, `json` |
| `Check` | `id: CheckID`, `state: CheckState`, `code: ReasonCode`, `detail` |
| `ReasonCode` | open set of stable codes, e.g. `.signatureValid`, `.expired` |
| `Claim` | `id`, `value: JSONValue`, `selectivelyDisclosed`, `integrity` |
| `JSONValue` | `.null`, `.bool`, `.integer`, `.number`, `.string`, `.array`, `.object` |

`report.json` is the same report in the language-neutral
[JSON schema](../reference/report-schema.md).

## Binary size

The static libraries inside the XCFramework are large (about 30 MB per
architecture) because they are unlinked archives. The code that ends up in an
app is about 1.2 MB per architecture before App Store compression.

## Trust anchors

When the issuer signs with a certificate, pass the root you trust:

```swift
let verifier = try Verifier(trustAnchors: [.certificate(rootCertificateData)])   // DER or PEM
let report = try await verifier.inspect(.data(mdocBytes))
let chained = report.signature.keySource == .trustedCertificate
```

`.trustedCertificate` means the embedded chain validates to one of your
anchors. A chain that reaches none leaves the signature check
`.unknown` (`CERTIFICATE_NOT_ANCHORED`). Revocation is not checked.

## Presentations you requested

```swift
let expected = PresentationContext(
    nonce: nonceISent,
    audience: "https://verifier.example.org",
    maxAge: 300
)
let report = try await verifier.inspect(.text(presentation), expecting: expected)
let bound = report.check(.presentationBinding).state == .passed
```

Both nonce and audience are needed for the check to pass; a mismatch fails
it and the verdict becomes `.rejected`. For an mdoc, set `sessionTranscript`
to the CBOR `SessionTranscript` of the session and the device signature is
verified over it.

## Verify against a policy

`inspect` reports; `verify` decides, using the issuers in your
[trust packs](../reference/trust-pack.md).

```swift
// The signer key ships with your app; the pack itself can be updated.
let pack = TrustPack.signed(packData, signerKeys: [signerJWK], minimumVersion: lastSeenVersion)
let verifier = try Verifier(trustPacks: [pack])

let report = try await verifier.verify(
    .text(presented),
    policy: .studentEligibility,
    context: VerifyContext(
        presentation: PresentationContext(nonce: nonce, audience: "https://verifier.example.org")),
    resolver: statusLists)          // optional

switch report.verdict {
case .accepted:
    print("Student, per \(report.issuer?.displayName ?? "")")
    print(report.attributes.map { "\($0.id) = \($0.value)" })
case .rejected:
    print("Rejected:", report.checks.filter { $0.state == .failed }.map(\.code))
default:
    // Nothing failed, but something the policy needs is not established.
    print("Not accepted:", report.checks.filter { $0.state == .unknown }.map(\.code))
}
```

Persist `verifier.trustPacks.first?.version` and pass it as `minimumVersion`
next time. A pack that cannot be trusted throws `VerifierError.invalidTrustPack`.

Policies: `.studentEligibility`, `.studentInstitution("issuer-id")`,
`.studentPerson` (also needs `humanCheckConfirmed: true` in the context once
a person compared the disclosed name or portrait with the presenter), and
`.allowingStaticCredential()` for static QR codes, which drops the holder
proof requirement.

### Status lists

VCheckLib never uses the network. Implement `ResourceResolver` with
`URLSession` and pass it to `verify`:

```swift
struct StatusLists: ResourceResolver {
    func fetch(_ url: String) async throws -> Data {
        // The URL comes from the credential: https only, bounded size and time.
        guard let url = URL(string: url), url.scheme == "https" else { throw URLError(.badURL) }
        let (data, response) = try await URLSession.shared.data(from: url)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
        return data
    }
}
```

Without a resolver, or when a fetch fails, `credentialStatus` is `unknown`
and the verdict is `incomplete`, never `accepted`.

## Request a presentation (OpenID4VP)

```swift
// Once: the key and certificate that identify you to wallets.
let verifier = try Verifier(
    trustPacks: [pack],
    requestSigner: RequestSigner(privateKeyPEM: keyPEM, certificateChainPEM: chainPEM))

// 1. Start. The SDK picks the client identifier (x509_hash), a random nonce
//    and state, a key for the encrypted response, and the query.
let started = try verifier.startPresentation(
    policy: .studentEligibility,
    request: PresentationRequest(
        responseURI: "https://verifier.example/response/\(id)",   // id: random, per request
        requestURI: "https://verifier.example/request/\(id)"))
let url = try started.requestURL()          // show as a QR code
save(started.json, for: id)                 // a secret: it holds the response key

// 2. The wallet fetches the request from your request URI.
//    Content-Type: application/oauth-authz-req+jwt
let object = try verifier.requestObject(for: try Transaction(json: load(id)))

// 3. The wallet posts its encrypted response to your response URI.
var transaction = try Transaction(json: load(id))
let report = try await verifier.verifyResponse(
    .form(body), transaction: &transaction, policy: .studentEligibility)
save(transaction.json, for: id)             // used up: store before acting
if report.verdict == .accepted {
    let student = report.credentials[0].report
}
```

Without a `requestSigner`, leave `requestURI` out: the whole request is then
in the URL, unsigned, which wallets that follow HAIP refuse.

A response posted twice is rejected the second time with
`.transactionAlreadyUsed`, provided you stored the used transaction.
Responses are encrypted (`direct_post.jwt`) unless you pass
`encryptResponse: false`, and carry SD-JWT VC or mdoc; see
[OpenID4VP](../reference/openid4vp.md) for the keys involved and for what is
not covered.
