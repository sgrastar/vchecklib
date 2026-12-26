# FFI contract for Swift, Kotlin and React Native

`crates/vchecklib-ffi` defines the one surface every non-Rust SDK is built
on. It is generated with UniFFI (proc-macro mode, no UDL file). This document
is the contract; the Swift SDK implements it today, and the Kotlin and React
Native SDKs are designed against it.

## Principles

1. **No logic in bindings.** A binding converts types and schedules work.
2. **Same vocabulary everywhere.** Closed sets cross as the strings used in
   the JSON report (`"issuer_signature"`, `"passed"`, `"SIGNATURE_VALID"`).
3. **Typed and JSON together.** `FfiReport` carries typed fields and the full
   schema-versioned JSON, so a bridge that can only pass strings (React
   Native) loses nothing.
4. **Errors are not results.** Only configuration problems are errors.
5. **Parity is tested.** Every binding must pass `test-vectors/manifest.json`.

## Surface

```
object  FfiVerifier
  constructor(config: FfiVerifierConfig) throws FfiError
  inspect(input: FfiInput, format: FfiFormatHint?, presentation: FfiPresentationContext?) throws FfiError -> FfiReport
  verify(input: FfiInput, format: FfiFormatHint?, policy: FfiPolicy, context: FfiVerifyContext) throws FfiError -> FfiReport
  requiredResources(input: FfiInput, format: FfiFormatHint?, context: FfiVerifyContext) throws FfiError -> [String]
  trustPacks() -> [FfiTrustPackInfo]

record  FfiVerifierConfig { knownKeys: [FfiKnownKey], trustAnchors: [bytes], fixedTime: i64?, clockSkewSecs: u32?, limits: FfiLimits?,
                            trustPacks: [FfiTrustPack], localTrust: [String] }
record  FfiTrustPack      { pack: bytes, signerKeys: [String], minimumVersion: u64? }
record  FfiTrustPackInfo  { packId, version, issuedAt, expiresAt, source, signerFingerprint }
record  FfiPolicy         { id: String, institution: String?, allowStaticCredential: bool, statusMaxAgeSecs: u32? }
record  FfiVerifyContext  { presentation: FfiPresentationContext?, resources: [FfiResource], humanCheckConfirmed: bool }
record  FfiResource       { url: String, bytes: bytes, fetchedAt: i64 }
record  FfiAttribute      { id, valueJson, claim }
record  FfiPresentationContext { nonce: String?, audience: String?, maxAgeSecs: u32?, sessionTranscript: bytes? }
record  FfiKnownKey       { json: String, issuer: String? }
enum    FfiInput          { Text(text), Bytes(bytes) }
enum    FfiFormatHint     { SdJwt, Jwt, W3cJson, Mdoc }
record  FfiReport         { schemaVersion, verdict, format, formatProfile, policyId, policyVersion,
                            issuer, credentialTypes, signature, validity, checks, claims,
                            attributes: [FfiAttribute], embedded: [FfiReport], verifiedAt, coreVersion, json }
record  FfiCheck          { id, state, code, detail }
record  FfiClaim          { id, valueJson, disclosed, selectivelyDisclosed, integrity }
error   FfiError          { Configuration(reason), InvalidKey(reason), InvalidTrustAnchor(reason), InvalidPresentationContext(reason),
                            InvalidTrustPack(reason), InvalidPolicy(reason), InvalidRequest(reason) }
record  FfiPresentationRequest { response_uri, request_uri?, client_id?, encrypt_response?, request_uri_post,
                                 dcql_query?, trusted_authorities?, nonce?, state?, lifetime_secs? }
record  FfiTransaction    { json, client_id, response_uri, nonce, state?, dcql_query, expires_at, used, request_parameters,
                            request_uri?, response_encrypted, response_key_id? }   // Debug is redacted
record  FfiRequestSigner  { private_key_pem, certificate_chain_pem }   // member of FfiVerifierConfig; Debug is redacted
enum    FfiResponseInput  { Form(body), Json(text) }
record  FfiResponseReport { verdict, code, detail?, policy_id, policy_version, credentials[], verified_at, json, ... }
record  FfiResponseOutcome { report, transaction }
method  start_presentation(policy, request) -> FfiTransaction
method  verify_response(transaction_json, response, policy, context) -> FfiResponseOutcome
method  response_required_resources(transaction_json, response, context) -> [String]
func    read_transaction(json) -> FfiTransaction
func    request_url(transaction_json, endpoint) -> String
method  request_object(transaction_json, wallet_post_body?) -> String

A transaction crosses the boundary as its JSON text: the host stores that
text, and `verify_response` returns the used-up transaction to store in its
place.

func coreVersion() -> String
func reportSchemaVersion() -> u32
func enabledFormats() -> [String]
func defaultLimits() -> FfiLimits
```

Times are Unix seconds (`i64`). Claim and attribute values are JSON text.

**No callbacks cross the boundary.** `verify` never fetches. A binding that
offers a resolver asks `requiredResources` for the URLs, fetches them with
the platform's HTTP client, and calls `verify` with the bytes. This keeps
networking, cancellation and threading entirely in the host language, and
means a binding without a resolver is still complete. Policies cross as
their stable identifier; an unknown identifier or an inconsistent
combination is `InvalidPolicy`, not a report.

## Threading and async

`inspect` is synchronous and CPU-bound (well under a millisecond for typical
credentials). Each SDK exposes it as its platform's asynchronous primitive
and runs it off the UI thread:

| SDK | Public API | Runs on |
|---|---|---|
| Swift | `func inspect(_:as:expecting:) async throws`, `func verify(_:policy:as:context:resolver:) async throws` | detached task; cancellation checked before and after. The resolver runs in the caller's task |
| Kotlin | `suspend fun inspect(...)` | `Dispatchers.Default`; cooperative cancellation |
| React Native | `inspect(...): Promise<Report>` | native module queue |

When `verify` adds host-provided resolvers, they will be UniFFI callback
interfaces with `async` methods, so each platform implements networking with
its own stack (URLSession, the host's HTTP client, `fetch`). The synchronous
`inspect` remains.

## Panics

The release profile unwinds. `inspect` is declared as throwing, so a panic in
the core surfaces as an error (`VerifierError.internal` in Swift) instead of
terminating the app.

## Versioning

| What | Rule |
|---|---|
| FFI functions and records | The generated bindings and the native library are always built and shipped together. UniFFI checksums reject a mismatch at load time |
| String vocabularies | Additive. A binding must tolerate unknown reason codes. An unknown verdict, check id or state is an internal error, since those are closed |
| Report JSON | `schemaVersion`; see the [schema reference](../reference/report-schema.md) |

## Swift (implemented)

- `packages/swift`: `VCheckLib` (public facade), `VCheckLibBindings`
  (generated, not re-exported), `VCheckLibFFI.xcframework` (static library
  for iOS arm64, iOS Simulator arm64 + x86_64, macOS arm64).
- `scripts/build-xcframework.sh` builds all slices and regenerates the
  bindings and the `ReasonCode` constants.
- Public types are hand-written Swift values (`Sendable`, `Hashable`); the
  generated `Ffi*` types do not leak into the API.

## Kotlin and Android (planned; bindings compiled and run on the JVM)

`scripts/generate-kotlin-bindings.sh` generates `io.vchecklib.ffi` from the
same library. `scripts/check-kotlin.sh` compiles the generated bindings with
`kotlinc` together with [`packages/kotlin/smoke/Smoke.kt`](../../packages/kotlin/smoke/Smoke.kt)
and runs it on the JVM against the shared fixtures: `inspect` for SD-JWT VC
and mdoc, `verify` with a signed trust pack, a policy, session binding and a
status list, and both configuration errors. It needs a JDK, `kotlinc` and the
JNA jar (`JNA_JAR`); it downloads nothing. Last run with Kotlin 2.5.0 and
JNA 5.17.0 on macOS arm64. CI pins JNA by SHA-256 but takes whatever Kotlin
and JDK the runner and Homebrew provide; pin them when the Kotlin SDK gets
its own build.

This shows the contract works from Kotlin. It is a host JVM check, not an
Android build, and not the Kotlin SDK.

The error fields are named `reason`, not `message`: a field called `message`
collides with `Throwable.message` in the generated Kotlin exception classes
and does not compile.

Packaging is not part of this stage. The plan:

- `packages/kotlin`: Gradle Android library `io.vchecklib:vchecklib-android`.
- Native libraries for `arm64-v8a`, `armeabi-v7a`, `x86_64` built with
  `cargo-ndk` and placed in `jniLibs`; UniFFI's Kotlin bindings load them
  through JNA.
- A hand-written facade mirroring the Swift one: `Verifier`,
  `CredentialInput.Text/Bytes`, `suspend fun inspect`, sealed/enum types.
- The same manifest test, run as an instrumented or JVM host test.
- Dependencies of the published AAR are limited to JNA and
  `kotlinx-coroutines-core`.

Open point: JNA adds roughly 1 MB per ABI. UniFFI's JNI-free alternatives
should be re-evaluated when this work starts.

## React Native (planned)

- `@vchecklib/react-native`: a TypeScript facade over a TurboModule
  (Codegen spec), implemented on iOS by calling `VCheckLib` and on Android by
  calling the Kotlin SDK. No verification logic in JavaScript.
- The bridge passes the credential as a string (or base64 for binary mdoc)
  and returns `FfiReport.json`. TypeScript types are written against the
  report schema; reason codes are a string union generated from the same
  list as the Swift constants.
- The same manifest test runs in a JavaScript test harness on both platforms.

## Parity test

A binding is conformant when, for every case in `test-vectors/manifest.json`
at the manifest's fixed time, it reports the expected verdict, format,
issuer, key source, check states and reason codes, claim values and embedded
reports. `crates/vchecklib/tests/fixtures.rs` (Rust) and
`packages/swift/Tests/VCheckLibTests/ManifestTests.swift` (Swift) check all
of these. `crates/vchecklib-cli/tests/cli.rs` checks the verdict, the exit
code and every expected check through the CLI's JSON output; it prints the
SDK's report unchanged, so it does not repeat the claim-level assertions.
