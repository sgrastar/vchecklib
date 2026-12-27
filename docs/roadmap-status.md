# Roadmap status

Where the implementation stands against the product specification (a
planning document that is not part of this repository), what was
deliberately left for later, and which questions are still open.

Last updated for version 0.1.0 (unreleased).

## Stage 0: Foundation

| Deliverable | Status | Where |
|---|---|---|
| Workspace and dependency policy | done | `Cargo.toml`, [policy](dependencies/policy.md), `scripts/dependencies.py` |
| Core types: report, checks, reason codes | done | `crates/vchecklib-core/src/report.rs` |
| Crypto and I/O abstractions | done: `CryptoProvider`, `Clock`. Resolver, trust and status interfaces are designed with `verify` | `crypto.rs`, facade |
| JOSE and CBOR foundations | done | `jose/`, `formats/cbor.rs`, `formats/cose.rs` |
| UniFFI basis for Swift and Kotlin | done; Swift complete, Kotlin bindings compiled and run on the JVM against the shared fixtures (`scripts/check-kotlin.sh`), not packaged | `crates/vchecklib-ffi`, [FFI contract](design/ffi-contract.md) |
| Fixtures | done: 4 specifications' published vectors, 330 own cases, 10 cases from 7 responses of an independent wallet | `test-vectors/` |
| CI | done: runs on every pull request and on pushes to `develop` and `main` (Rust on Linux and macOS, the Swift package and Apple targets) | `.github/workflows/ci.yml`, `scripts/check.sh` |

## Stage 1: Universal Inspector

| Deliverable | Status |
|---|---|
| Own JOSE and COSE processing | done |
| SD-JWT VC | done (draft 22) |
| ISO mdoc | done for issuer data authentication and for ECDSA / EdDSA device authentication; MAC device authentication deferred |
| Legacy JWT VC (W3C VC 1.1 JWT) | done |
| Selected W3C VC with Data Integrity | done: VC 2.0 JOSE, `eddsa-jcs-2022` |
| Import | done for text and binary input, including base64url and hex mdoc |
| QR scanning | **not done**: belongs to the iOS reference app, which was excluded from this stage by decision. The SDK accepts whatever a scanner decodes |
| CLI | done: `inspect`, `verify`, `formats` |
| Documented standards coverage | done: [coverage](standards/coverage.md) |
| Positive and negative examples | done: 108 `inspect` cases over 77 inputs, shared manifest |
| Public Rust and Swift quickstarts | done: [Rust](quickstart/rust.md), [Swift](quickstart/swift.md), [CLI](quickstart/cli.md) |

Completion condition of stage 1 in the specification: "standards coverage is
documented; positive and negative examples; Rust and Swift SDK quickstarts
are public". The first two are met. The quickstarts are written and tested, and the repository is
public; the packages are not published yet.

## Deviations from the specification

| Specification | Implementation | Reason |
|---|---|---|
| Separate crates for JOSE, COSE and each format | Modules of `vchecklib-core` behind features | The specification's own advice: split when needed |
| `Verifier::offline()` then `inspect(...).await?` | Same, plus `inspect_blocking` | Offline synchronous API is called for in section 7.3 |
| Swift `Verifier(trustStore:network:)` | `Verifier(knownKeys:trustAnchors:trustPacks:clock:clockSkew:limits:)`; the resolver is an argument of `verify` | Trust packs replace a trust-store object; a resolver per call keeps the verifier a value type without I/O |
| `TrustProvider`, `StatusProvider`, `PolicyEvaluator` extension interfaces | Trust is data (trust packs); status and the three student policies are built in | No second implementation exists to shape the interfaces yet |
| Gateway (HTTPS relay for web verifiers) | Not built | A separately deployed server; outside "SDK and CLI" |
| Verdicts `accepted / rejected / incomplete / unsupported` | Adds `inspected` for "parsed, nothing failed, nothing decided" | `inspect` has no policy, so it cannot say `accepted`; definite failures are `rejected` as the specification lists them (D-07) |
| iOS reference app | Not built | Excluded from this stage by decision |

## Stage 2: Student Verifier

| Deliverable | Status |
|---|---|
| `verify` with policies; verdicts `accepted` and `incomplete` | done: `student.eligibility`, `student.institution`, `student.person` (D-16, D-19) |
| Trust Pack | done: signed packs, rollback protection, expiry, local trust data ([format](reference/trust-pack.md), D-17) |
| Status | done: IETF Token Status List (draft 22; the reference in an SD-JWT VC, a JWT credential or an mdoc; the list as a JWT or a CWT) and W3C Bitstring Status List v1.0, fetched by the host (D-18) |
| Student profile | done: attribute mapping per issuer and credential type, in the trust pack |
| Host resource resolver | done: `ResourceResolver` in Rust and Swift; the CLI takes files |
| Exposure | done: Rust, CLI (`verify`), FFI, Swift |
| Own OpenID4VP / DCQL | done with SD-JWT VC and mdoc: request, transaction, response verification, replay rejection; encrypted responses (`direct_post.jwt`) and signed request objects with `x509_hash` for HAIP wallets ([OpenID4VP](reference/openid4vp.md)). `trusted_authorities` of type `aki` is written and checked. **Not done**: W3C formats in a response, other `trusted_authorities` types, a test against a wallet that enforces trust in the verifier (one development wallet has been tested: see open item 12) |
| QR and Gateway | **not done**: the reference app and the Gateway are outside the "SDK and CLI" scope chosen so far. A relay exists as an example for interoperability tests (`crates/vchecklib/examples/relay_server`, [guide](guides/wallet-testing.md)); it is a test tool, not the Gateway |
| Acceptance criteria AC-01 to AC-13 | compared once with the specification, before OpenID4VP was built, and the gaps inside the SDK found then were closed. **Not repeated** since; to be done again when the stage is complete |

`verify` currently takes one credential: an SD-JWT VC (with or without Key
Binding), an mdoc response with one document, or a single W3C credential.
A response to an OpenID4VP request may hold several of them; `verify_response`
evaluates each. W3C presentations are still not verified against a policy
(D-20, D-25).

## Deferred

- OpenID4VP: the Digital Credentials API, `transaction_data`, W3C formats
  in a response, `trusted_authorities` of types other than `aki`. mdoc MAC
  authentication, proximity transports.
- Trust: JWT VC Issuer Metadata, `did:web`, external trust lists, revocation
  of certificates, the IACA profile.
- Status: status list aggregation, status lists secured with a MAC, the
  identifier list of an mdoc, multi-bit Bitstring entries, a cache contract for the resolver.
- Policies beyond the three student policies; display metadata.
- Kotlin and Android packaging, React Native module, WASM.
- iOS reference app, QR scanning, Gateway.

## Open questions

Decisions that could not be made from the specification alone. Defaults were
chosen so that work could proceed; each is cheap to change now and more
expensive after the first release.

| # | Question | Current default |
|---|---|---|
| 1 | **Verdict of `inspect` when the signature cannot be checked.** | Decided: definite failures are `rejected` (D-07); an unverifiable signature stays `inspected`, and the CLI offers `--require-signature` (D-15) |
| 2 | **Minimum supported Rust version.** | Not declared. Developed with Rust 1.101; `repeat_n` needs 1.82 or later. Needs a deliberate choice and a CI job |
| 3 | **SD-JWT VC draft tracking.** | Pinned to draft 22. Policy for following later drafts and the eventual RFC is undecided |
| 4 | **`did:key` with P-256 / P-384.** | Unsupported, because `ring` cannot decompress points. Options: own decompression (field arithmetic), a second backend, or leave to `did:jwk` |
| 5 | **Non-preferred CBOR encodings in mdoc.** | Tolerated. Rejecting them is stricter but may fail real wallets; needs interop data |
| 6 | **ES512 and other algorithms.** | Unsupported (`ring` has no P-521). Needed only if a target ecosystem uses them |
| 7 | **Additional Data Integrity suites.** | Only `eddsa-jcs-2022`. `ecdsa-jcs-2019` is cheap; RDFC suites need JSON-LD (D-05) |
| 8 | **Repository location and package names.** | The repository is `github.com/sgrastar/vchecklib`. crates.io, Swift Package and Maven names are not reserved |
| 9 | **License confirmation.** | Apache-2.0 as proposed. `uniffi` (MPL-2.0) is linked into the XCFramework; `ring` is Apache-2.0 AND ISC. Needs a legal check before release |
| 10 | **XCFramework distribution.** | Built locally by script. Release needs a hosted zip with a checksum in `Package.swift` and a root-level `Package.swift` |
| 11 | **Test keys in the repository.** | Private test keys are committed so fixtures can be regenerated. Secret scanners will flag them |
| 12 | **Interoperability evidence.** | One wallet so far: seven responses (six presentations and one denial) from the EUDI Dev Wallet v3.15.1 (an unofficial development wallet, in a debug mode) are recorded in `test-vectors/interop/` and replayed by the tests. SD-JWT VC and mdoc are accepted end to end, each with its status list. Not done: a wallet that enforces verifier trust, other wallets and issuers, a conformance suite. Samples are collected with the relay example and the [test procedure](guides/wallet-testing.md) |
| 13 | **Security contact and disclosure process.** | Placeholder in `SECURITY.md` |
| 15 | **Known keys and issuers.** | A `KnownKey` can be scoped to an issuer, but unscoped keys remain the default for a short quickstart. Should scoping become mandatory? Related: mdoc has no issuer identifier to scope by |
| 16 | **VC 1.1 `sub` / `jti` mapping.** | Not applied. Decide whether to map or to cross-check them |
| 17 | **Unanchored chain when trust anchors are configured.** | Decided: `unknown / CERTIFICATE_NOT_ANCHORED` (D-13) |
| 18 | **X.509 depth.** | No revocation, name constraints or IACA profile, and `extKeyUsage` is not evaluated. Trust packs carry root or pinned certificates only |
| 19 | **Token Status List draft tracking.** | Pinned to draft 22, which is not yet an RFC. Same question as 3 |
| 20 | **Who signs trust packs, and how are signer keys rotated?** | Out of scope of the library: the caller supplies signer keys. A real deployment needs an operator and a rotation procedure |
| 21 | **Status list issuer.** | A list must be signed by the registration that issued the credential: by one of its keys or under one of its certificates. The issuer a Token Status List names is not compared, so with a root shared by several issuers any of them can sign for the others; the advice is to register the issuing CA or signer of each. Both specifications allow a separate status issuer; supporting one, or telling issuers under a shared root apart, needs a way to register status signers |
| 22 | **Bitstring list identity.** | The list credential's `id` is not compared with `statusListCredential`. Should a mismatch be `STATUS_LIST_INVALID`? |
| 23 | **Definition of "student" attributes.** | Attribute names (`studentEligibility`, `validUntil`, `fullName`, `portrait`) and the rule that the credential's own expiry is a sufficient validity basis are this implementation's choice |
| 24 | **Human check evidence.** | `student.person` trusts the caller's boolean. Should the report carry who confirmed and when? |
| 14 | **Supply-chain tooling.** | CycloneDX SBOMs are generated and committed. `cargo audit` / `cargo deny` and size tracking are not set up |
| 25 | **Encrypted responses.** | Implemented (D-27): the SDK makes a P-256 key per request and stores it in the transaction. Open: is a transaction that holds a private key acceptable to every operator, or is a host-held key (callback) needed as an alternative? |
| 26 | **Signed requests.** | Implemented for ECDSA P-256 keys given as PKCS#8 (D-27). Open: signing with a key in an HSM or KMS; which certificate profile and trust list wallets will require of a verifier |
| 27 | **Strictness of a response.** | One bad presentation rejects the whole response (D-23). Wallets that send an extra, unusable credential would be rejected; needs interop data |
| 28 | **Session binding.** | The response is not bound to the browser or device that saw the request. Is that the application's task, or should the SDK model the response code redirect? |
| 29 | **Transaction storage contract.** | The host must persist the used transaction atomically. Should the SDK offer a storage trait with a compare-and-set, to make the rule harder to get wrong? |
