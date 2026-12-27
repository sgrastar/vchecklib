# vchecklib

A verifier-only SDK for digital credentials. It reads a credential, checks
everything that can be checked, and tells you — check by check — what was
established and what was not.

- **Verifier only.** No issuing, no wallet, no holder keys.
- **Implemented from the standards.** SD-JWT VC, ISO mdoc, W3C VC (JWT, JOSE,
  Data Integrity), JOSE, COSE and CBOR handling are written here. No existing
  credential library is wrapped.
- **I/O-free core.** No network client, async runtime, database or clock is
  built in. The same input at the same time always yields the same report.
- **One core, several languages.** Rust crate, Swift Package (XCFramework) and
  CLI today; the Kotlin and React Native SDKs reuse the same FFI contract.
- **Honest results.** No boolean `isValid`. A report lists ten independent
  checks, each `passed`, `failed`, `unknown`, `not_applicable` or `not_run`,
  with a stable reason code.

> **Status: 0.1, pre-release; nothing is published yet.** Two things work:
> `inspect`, the *Universal Inspector* (roadmap stage 1), analyses a
> credential offline and decides nothing; `verify` (stage 2) decides whether
> a credential satisfies a policy, with trust packs, revocation status and
> OpenID4VP requests and responses. **It has been tested against one
> independent wallet, a development wallet in a debug mode** (seven recorded
> responses in [test-vectors/interop](test-vectors/interop/README.md)),
> and makes no interoperability claim beyond those runs: see
> [testing against a real wallet](docs/guides/wallet-testing.md) and
> [what is and is not implemented](docs/roadmap-status.md).

## What it reads

| Format | Identifier | Notes |
|---|---|---|
| IETF SD-JWT VC | `dc+sd-jwt` | Disclosures, Key Binding JWT |
| ISO/IEC 18013-5 mdoc | `mso_mdoc` | `IssuerSigned`, `Document`, `DeviceResponse`; binary, base64url or hex |
| W3C VC 1.1, JWT | `jwt_vc_json`, `jwt_vp_json` | |
| W3C VC 2.0, JOSE | `vc+jwt`, `vp+jwt` | |
| W3C VC Data Integrity | `ldp_vc`, `ldp_vp` | `eddsa-jcs-2022` cryptosuite |

Signature algorithms: ES256, ES384, EdDSA (Ed25519), RS256, PS256.
The full matrix, including what is rejected on purpose, is in
[docs/standards/coverage.md](docs/standards/coverage.md).

## Quickstart: Rust

```toml
[dependencies]
vchecklib = { git = "https://github.com/sgrastar/vchecklib" }   # not on crates.io yet
```

```rust
use vchecklib::{CheckId, CheckState, CredentialInput, Verdict, Verifier};

let verifier = Verifier::offline();
let report = verifier.inspect(CredentialInput::text(raw_credential)).await?;

if report.verdict == Verdict::Inspected {
    let signature = report.check(CheckId::IssuerSignature);
    println!("issuer signature: {} ({})", signature.state.as_str(), signature.code.as_str());
    for claim in &report.claims {
        println!("{} = {} [{}]", claim.id, claim.value, claim.integrity.as_str());
    }
}
// `Inspected` means nothing failed, never "accepted": issuer trust is not evaluated here.
assert_eq!(report.check(CheckId::IssuerTrust).state, CheckState::NotRun);
```

`inspect` needs no async runtime; `inspect_blocking` is the synchronous form.
More in [docs/quickstart/rust.md](docs/quickstart/rust.md).

## Quickstart: Swift

Add the package, then:

```swift
import VCheckLib

let verifier = try Verifier()
let report = try await verifier.inspect(.text(rawCredential))

switch report.check(.issuerSignature).state {
case .passed: print("signature verified with a \(report.signature.keySource!) key")
case .failed: print("signature is invalid")
default: print("signature could not be checked: \(report.check(.issuerSignature).code)")
}
for claim in report.claims {
    print(claim.id, claim.value, claim.integrity)
}
```

A released package ships the core prebuilt, so app developers need no Rust
toolchain. Until the first release, build the XCFramework once from a
checkout with `scripts/build-xcframework.sh` (Rust and Xcode required).
More in [docs/quickstart/swift.md](docs/quickstart/swift.md).

## Decide, not just inspect

`inspect` never accepts anything. `verify` does, against a policy and the
issuers in a signed [trust pack](docs/reference/trust-pack.md):

```rust
let trust = vchecklib::load_trust_pack(&pack, &pack_signer_keys, last_seen_version)?;
let verifier = Verifier::builder().trust_store(trust).build()?;
let report = verifier.verify(input, &Policy::student_eligibility(), context).await?;
// accepted: trusted issuer, valid, not revoked, bound to this session, states a student status.
// incomplete: nothing failed, but something the policy needs could not be established.
assert!(matches!(report.verdict, Verdict::Accepted | Verdict::Incomplete | Verdict::Rejected | Verdict::Unsupported));
```

```swift
let verifier = try Verifier(trustPacks: [.signed(pack, signerKeys: [signerJWK])])
let report = try await verifier.verify(.text(presented), policy: .studentEligibility, context: context)
```

Revocation is checked against IETF Token Status List and W3C Bitstring
Status List. vchecklib never opens a connection: your application fetches
the list through a `ResourceResolver`, and a list that is missing or stale
makes the verdict `incomplete`, never `accepted`.

To ask a wallet for a credential, the same verifier starts an
[OpenID4VP](docs/reference/openid4vp.md) request and verifies the response:

```rust
let mut transaction = verifier.start_presentation(&policy, PresentationRequest {
    response_uri: format!("https://verifier.example/response/{id}"), // id: random, per request
    request_uri: Some(format!("https://verifier.example/request/{id}").into()),
    ..Default::default()
})?;
show_qr_code(&transaction.request_url("openid4vp://"));
store(&transaction.to_json_string());
// ... the wallet fetches verifier.request_object(&transaction, None)? from the request URI,
//     then posts its encrypted response to your response URI ...
let report = verifier.verify_response_blocking(
    &mut transaction, &ResponseInput::Form(body), &policy, &VerifyContext::default())?;
store(&transaction.to_json_string()); // used up: the same response is rejected next time
```

The query asks only for what the policy needs. With a request signing key
(`Verifier::builder().request_signer(..)`) the request is what wallets that
follow HAIP expect: signed, identified by your certificate (`x509_hash`),
and answered with an encrypted response that the SDK decrypts with a key it
made for that request. Responses carry SD-JWT VC or mdoc. Tested against one
development wallet, which did not enforce trust in the verifier's
certificate ([recorded runs](test-vectors/interop/README.md)); not against
a wallet that does.

The HTTP endpoints around these calls are in the example
`crates/vchecklib/examples/relay_server`, a small relay for trying a real
wallet. [Testing against a real wallet](docs/guides/wallet-testing.md) is the
procedure:

```console
$ cargo run -p vchecklib --example relay_server -- --public-url https://<tunnel-host> \
    --policy student.eligibility --local-trust trust.json
```

## Quickstart: CLI

```console
$ cargo install --path crates/vchecklib-cli
$ vchecklib inspect test-vectors/fixtures/student-id-x5c.sdjwt
INSPECTED - contents shown; no acceptance decision was made
format      dc+sd-jwt (sd-jwt-vc-draft-22)
...
  [ok ] issuer_signature            SIGNATURE_VALID
         verified with the key of the embedded certificate; the certificate chain was not validated
  [ .  ] issuer_trust                TRUST_NOT_EVALUATED
...
$ vchecklib inspect credential.jwt --json --key issuer-jwks.json
$ vchecklib verify presented.sdjwt --policy student.eligibility \
    --trust-pack students.pack.jwt --pack-key pack-signer.jwk.json \
    --nonce "$NONCE" --audience https://verifier.example.org
```

More in [docs/quickstart/cli.md](docs/quickstart/cli.md).

## Try positive and negative examples

`test-vectors/` contains fictional student credentials in every supported
format, tampered, expired, replayed and mis-chained variants, and the expected result of each:

```console
$ vchecklib inspect test-vectors/invalid/sdjwt-forged-disclosure.sdjwt
$ vchecklib inspect test-vectors/invalid/mdoc-tampered-element.cbor
$ vchecklib inspect test-vectors/invalid/sdjwt-alg-none.sdjwt
```

The Rust tests, the Swift tests and the CLI tests all run the same
[manifest](test-vectors/manifest.json), which is how equivalent behaviour
across languages is enforced.

## Documentation

| | |
|---|---|
| [Architecture and design](docs/design/architecture.md) | Crates, data flow, verdict and check semantics |
| [Design decisions](docs/design/decisions.md) | Why ring, why these parsers, what was rejected |
| [FFI contract](docs/design/ffi-contract.md) | The surface shared by Swift, Kotlin and React Native |
| [Report schema](docs/reference/report-schema.md) | JSON shape, `schemaVersion`, stability rules |
| [Reason codes](docs/reference/reason-codes.md) | Every code and when it appears |
| [Trust packs](docs/reference/trust-pack.md) | Whom `verify` trusts: format, signing, rollback, profiles |
| [OpenID4VP](docs/reference/openid4vp.md) | Requesting a presentation, transactions, verifying the response |
| [Testing against a real wallet](docs/guides/wallet-testing.md) | A relay server example, and how to run and record an interoperability test |
| [Standards coverage](docs/standards/coverage.md) | Specification revisions, supported and unsupported features |
| [Security model](docs/security/security-model.md) | Threats, input hardening, what a report does not prove |
| [Dependency policy](docs/dependencies/policy.md) and [report](docs/dependencies/dependency-report.md) | Every shipped crate and its license |
| [Roadmap status](docs/roadmap-status.md) | Done, deferred, open questions |
| [Test vectors](test-vectors/README.md) | Provenance and how fixtures are generated |

## Building

```console
$ scripts/check.sh                 # format, lint, feature matrix, tests, docs, dependency policy
$ scripts/build-xcframework.sh     # packages/swift/VCheckLibFFI.xcframework (macOS + Xcode)
$ cd packages/swift && swift test
$ scripts/check-kotlin.sh          # compiles the Kotlin bindings, smoke test on the JVM
```

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).
The keys under `test-vectors/keys/` are public test keys. Never trust them.

## License

Apache-2.0. See [LICENSE](LICENSE).
