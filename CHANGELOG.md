# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Until 1.0, minor
versions may contain breaking changes; each one is called out below.

Two things are versioned independently of the crate version and never change
silently: the report `schemaVersion` and the meaning of existing reason codes.

## [Unreleased]

### Added

Roadmap stage 2 (Student Verifier), first part.

- `verify`: decides whether a credential satisfies a policy. Verdicts
  `accepted`, `incomplete`, `rejected`, `unsupported`. Built-in policies
  `student.eligibility`, `student.institution`, `student.person`.
- Trust packs: signed (compact JWS, caller-supplied signer keys, rollback
  protection, expiry) and local unsigned trust data; issuers are registered
  per format and credential type.
- Credential status: IETF Token Status List (draft 22, JWT) and W3C
  Bitstring Status List v1.0. Lists are fetched by the host through a
  `ResourceResolver` and must be signed by the credential's issuer.
- Status of an mdoc: the `status.status_list` reference in the
  MobileSecurityObject (ISO/IEC 18013-5 second edition) is evaluated like
  that of an SD-JWT VC; before, such a credential ended as `incomplete`
  (`STATUS_METHOD_UNSUPPORTED`). Status List Tokens are read in CWT form
  (`application/statuslist+cwt`, COSE_Sign1) as well as in JWT form, for
  either kind of credential: a host fetches the URL and needs no `Accept`
  header. 39 fixture cases (330 in all), and an mdoc presentation of an
  independent wallet that is now `accepted`, with its list in both forms.

### Changed

- A Status List Token is refused (`STATUS_LIST_INVALID`) when it has a
  not-before time in the future (`nbf`, CWT claim 5) or names an audience.
  With the clock skew taken off the verification time, it counts as expired
  at its expiry time, not one second after.
- A status list verified with a key that a DID in the token itself encodes
  no longer counts for an issuer registered without an identifier (by
  certificate alone): `STATUS_LIST_SIGNATURE_UNVERIFIED`. Before, such a
  list could state the status of that issuer's credentials.
- Certificate paths: a signing certificate whose `keyUsage` leaves out
  `digitalSignature` is refused: `CERTIFICATE_CHAIN_INVALID` for a
  credential, `STATUS_LIST_SIGNATURE_UNVERIFIED` for a status list.
- A Bitstring status list must be a W3C credential (`vc+jwt`, `jwt_vc_json`
  or `ldp_vc`); a credential of another format with the same type and claim
  names is `STATUS_LIST_INVALID`.
- A COSE header with more than 64 parameters in a bucket is refused, and a
  CBOR container no longer reserves memory for its declared length.
- In a build without the `status` feature no status list URL is reported
  as required.
- OpenID4VP 1.0 with DCQL, verifier side: `start_presentation` creates a
  `Transaction` (random nonce and state, a DCQL query that asks only for
  what the policy needs) and the request parameters and URLs;
  `verify_response` checks an unencrypted `direct_post` response against it
  and returns a `ResponseReport`. SD-JWT VC (Key Binding JWT) and mdoc
  (OpenID4VP handover). A transaction answers one response; a replay is
  `TRANSACTION_ALREADY_USED`. A query's requirement of a holder proof is
  enforced in addition to the policy. CLI commands `request` and `response`
  (the transaction file is locked and replaced atomically); FFI and Swift
  API. 19 reason codes (143 in total) and 50 response fixture cases.
- OpenID4VP for HAIP wallets: encrypted responses (`direct_post.jwt`,
  `ECDH-ES` on P-256 with `A128GCM` or `A256GCM`) and signed request objects
  (`ES256`, `x5c`, `x509_hash` or `x509_san_dns` client identifier,
  `request_uri` with GET or POST and `wallet_nonce`). The SDK generates the
  response key per request and stores its private half in the transaction;
  the request signing key is given to the verifier (`request_signer`).
  `Verifier::request_object`, CLI options `--signing-key`, `--certificate`,
  `--request-uri`, `--request-object`, `--no-encryption`; FFI and Swift API.
  mdoc handover with the encryption key thumbprint. Reason codes
  `RESPONSE_NOT_ENCRYPTED` and `RESPONSE_DECRYPTION_FAILED` (145 in total);
  28 more response fixture cases (78), encrypted by an implementation
  independent of the SDK.
- DCQL `trusted_authorities` of type `aki` (OpenID4VP 6.1.1). The default
  query names the certificate authorities of the trusted issuers, taken
  from the trust store's certificates, for every kind of credential whose
  issuers are all registered by certificate; `trusted_authorities: false`
  (CLI `--no-trusted-authorities`) leaves it out. In a response, a query
  with `aki` entries is checked against the certificate path that was
  validated up to a trust anchor: new reason code
  `DCQL_TRUSTED_AUTHORITY_NOT_MATCHED` (146 in total). A malformed
  `trusted_authorities` in a query of your own is now refused when the
  request is made; entries of other types are still sent and not
  evaluated. 18 more response fixture cases (96; 281 in all).
- A relay server example for testing against a real wallet
  (`cargo run -p vchecklib --example relay_server`): it starts requests,
  serves the signed request object, verifies the wallet's response and
  shows the report, using only the standard library for HTTP. With `--dump`
  it captures transactions, responses and the status lists it fetched for
  them, for replaying with `vchecklib response`. [Testing against a real wallet](docs/guides/wallet-testing.md)
  is the procedure.
- **Changed**: with `request_uri_post`, the request URL now also carries
  `client_metadata` without the response encryption key (formats and
  algorithms), as OpenID4VP 5.1 recommends for `request_uri_method=post`.
  The URL is about 640 characters instead of about 160. Not for a client
  identifier without an `x509_hash:` or `x509_san_dns:` prefix.
- More HAIP coverage: fixture cases for an encrypted response whose
  credential has a status list (valid, list not supplied, revoked, and sent
  to a request that cannot decrypt it), for the same with the credential
  and the status list token each carrying their signer's certificate in
  `x5c` under an issuer registered by root certificate alone
  (`trust/haip.json`), and for a transaction whose request is fetched with
  `request_uri_method=post` (106 response cases; 291 in all at that point). End-to-end
  tests of both paths in the SDK and in the relay example: the test wallet
  answers from the signed request object alone, and no status list is
  fetched for a response with another state, after the deadline, in the
  clear where encryption was asked for, or from an issuer that is not
  trusted. (A list is still fetched for a credential that is then turned
  down because it does not match the DCQL query.)
- **Changed**: `PresentationRequest` has the new member
  `trusted_authorities` (FFI `trusted_authorities`, Swift
  `trustedAuthorities`), and `query_for_policy` a fifth argument. `Report`
  has a private member, so it can no longer be built or destructured field
  by field outside the crate.
- **Changed**: `PresentationRequest.client_id` is optional and the response
  is encrypted by default; `request_uri_url` is gone (the request URI is
  part of the transaction, and `request_url` follows it); the transaction
  file and JSON are now secret. `CryptoProvider` has four new methods with
  defaults. New dependency of `vchecklib-crypto`: `p256`.
- CycloneDX 1.5 SBOMs for the Rust SDK, the CLI and the FFI library
  (`scripts/dependencies.py sbom`, committed under `docs/dependencies/sbom`).
- `scripts/check-kotlin.sh`: compiles the generated Kotlin bindings and runs
  a smoke test on the JVM against the shared fixtures.
- Data-minimisation tests for `verify` reports and CLI output.
- Profiles in trust packs map claims to attributes; reports gain
  `attributes` and the issuer name source `trusted_registry`.
- CLI `verify`; FFI `verify`, `requiredResources`, `trustPacks`; Swift
  `TrustPack`, `Policy`, `VerifyContext`, `ResourceResolver`,
  `Verifier.verify`.
- 30 reason codes for issuer trust, status, profile and human check (124 in
  total at that point), and 77 `verify` fixture cases.
- Dependency: `miniz_oxide` (behind the `status` feature) to decompress
  status lists with an output limit.

- `test-vectors/interop/`: seven responses (six presentations and one
  denial) captured from an independent wallet (EUDI Dev Wallet v3.15.1), replayed offline by the test
  `interop_response_cases`, each at the time it was received. The first
  evidence that is not made by this project; what it does and does not show
  is stated in `test-vectors/interop/README.md`.

### Changed

- `Limits` gains `max_status_list_bytes`; `FfiLimits` and Swift `Limits`
  likewise. `FfiReport` gains `attributes`. `Verifier.init` in Swift gains
  `trustPacks`.
- Report JSON always contains `attributes` (empty for `inspect`).

Roadmap stages 0 (Foundation) and 1 (Universal Inspector).

- `vchecklib` Rust facade: `Verifier::inspect`, runtime-free `async` API and a
  blocking form, known keys, fixed clock, resource limits.
- `vchecklib-core`: I/O-free inspection of SD-JWT VC, ISO mdoc, W3C VC 1.1
  JWT, W3C VC 2.0 JOSE and W3C Data Integrity (`eddsa-jcs-2022`), with own
  JOSE, COSE, strict JSON, deterministic-CBOR and JCS processing.
- `vchecklib-crypto`: `CryptoProvider` implementation backed by `ring`
  (ES256, ES384, EdDSA, RS256, PS256; SHA-256/384/512).
- Report schema version 1 with ten checks and stable reason codes. A check
  that definitely fails makes the verdict `rejected`.
- Presentation checks against caller-supplied session values: nonce,
  audience and proof age for Key Binding JWTs and W3C presentations, and
  mdoc ECDSA / EdDSA device authentication over a SessionTranscript.
- X.509 path validation of `x5c` / `x5chain` against caller-supplied trust
  anchors (`keySource: trusted_certificate`).
- CLI `--require-signature`: exit code 2 unless the issuer signature was
  verified with a key the caller vouches for.
- `vchecklib` CLI: `inspect` with human and JSON output.
- UniFFI contract (`vchecklib-ffi`), the `VCheckLib` Swift Package with an
  XCFramework for iOS, iOS Simulator and macOS, and Kotlin binding generation.
- Test vectors: published examples from RFC 7515, RFC 8037, RFC 9901 and
  W3C vc-di-eddsa, plus 108 `inspect` fixture cases with a manifest
  shared by the Rust, Swift and CLI tests.
- Dependency policy gate and generated dependency report.
### Changed

- FFI: the field of every `FfiError` variant is named `reason` instead of
  `message`, so that the generated Kotlin compiles. The Swift API is
  unchanged.

