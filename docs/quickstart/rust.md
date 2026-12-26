# Rust quickstart

## Add the crate

```toml
[dependencies]
vchecklib = { git = "https://github.com/sgrastar/vchecklib" }
```

The crate is not on crates.io yet; the lines below use the version form it
will have there.

The default features enable SD-JWT VC, mdoc, JWT-secured W3C credentials and
the default crypto backend. Data Integrity is opt-in:

```toml
vchecklib = { version = "0.1", features = ["w3c-di"] }      # add eddsa-jcs-2022
vchecklib = { version = "0.1", default-features = false,
              features = ["crypto-default", "sd-jwt"] }     # SD-JWT VC only
```

| Feature | Enables | Default |
|---|---|---|
| `crypto-default` | `RingProvider`, `Verifier::offline()` | yes |
| `sd-jwt` | IETF SD-JWT VC | yes |
| `mdoc` | ISO/IEC 18013-5 mdoc (adds `minicbor`, and `x509`) | yes |
| `x509` | `x5c` / `x5chain` keys and trust anchors (adds `x509-cert`); enable it yourself when building without `mdoc` | with `mdoc` |
| `jwt-vc` | W3C VC 1.1 JWT and VC 2.0 JOSE | yes |
| `w3c-di` | W3C Data Integrity, `eddsa-jcs-2022` | no |
| `all-formats` | all four formats | no |

A format that is compiled out is still recognized and reported as
`unsupported / FORMAT_NOT_ENABLED`; it is never misread as another format.

## Inspect a credential

```rust
use vchecklib::{CheckId, CredentialInput, Verdict, Verifier};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw = std::fs::read("test-vectors/fixtures/student-id-x5c.sdjwt")?;

    let verifier = Verifier::offline();
    let report = verifier.inspect_blocking(&CredentialInput::bytes(raw))?;

    match report.verdict {
        // Inspected: nothing failed. Rejected: the input is malformed or a
        // check failed. Either way the checks say what was established.
        Verdict::Inspected | Verdict::Rejected => {
            for check in &report.checks {
                println!("{:<28} {:<15} {}", check.id.as_str(), check.state.as_str(), check.code.as_str());
            }
            for claim in &report.claims {
                println!("{} = {} ({})", claim.id, claim.value, claim.integrity.as_str());
            }
        }
        Verdict::Unsupported => println!("not supported: {}", report.check(CheckId::Format).code.as_str()),
        _ => unreachable!("inspect never returns accepted or incomplete"),
    }
    Ok(())
}
```

Run the bundled example:

```console
$ cargo run -p vchecklib --example inspect -- test-vectors/fixtures/student-id-x5c.sdjwt
```

`CredentialInput::text` takes a string, `CredentialInput::bytes` takes raw
bytes (required for binary mdoc; text formats are accepted either way).

## Async without a runtime

```rust
let report = verifier.inspect(CredentialInput::text(raw)).await?;
```

The future never awaits I/O. It works under Tokio, async-std, a hand-written
executor, or none: vchecklib depends on no runtime.

## Errors versus reports

`Result::Err` means the *verifier* could not run (invalid configuration).
Everything about the *credential* — malformed, expired, badly signed,
unsupported — is in the report. You never need to match error strings to
find out what is wrong with a credential.

## Give the verifier a key you trust

Without configuration, a signature can be checked only against key material
found inside the credential (`x5c`, `did:key`, `did:jwk`). That proves the
credential was not altered. It does not prove who issued it.

If you already hold the issuer's public key, supply it:

```rust
use vchecklib::{KnownKey, Verifier};

let jwks = std::fs::read_to_string("issuer-jwks.json")?;
let verifier = Verifier::builder()
    .known_keys(KnownKey::from_jwk_or_set_json(&jwks)?)
    .build()?;
```

Private JWKs are refused. Which known keys are tried:

| The credential's `kid` | Keys tried |
|---|---|
| matches the `kid` of known keys | those keys only |
| matches none | known keys that have no `kid` |
| absent | every known key |

`signature.key_source` reports the key that actually verified the signature.
It is `CallerSupplied` only when one of your keys did; if the credential also
carries an `x5c` certificate or a DID key and that one verifies instead, the
report says so.

**Scope keys when you hold more than one issuer's.** An unscoped key is tried
for every credential, so a credential naming issuer A would verify under the
key of issuer B:

```rust
let keys = KnownKey::from_jwk_or_set_json(&jwks)?
    .into_iter()
    .map(|key| key.for_issuer("https://issuer.example.edu"));
let verifier = Verifier::builder().known_keys(keys).build()?;
```

A scoped key is offered only to credentials whose stated issuer is exactly
that identifier. mdoc has no issuer identifier and never matches a scoped key.

## Trust a certificate authority instead of a key

When the issuer signs with a certificate (`x5c` in a JWT, `x5chain` in an
mdoc), give the verifier the root you trust:

```rust
use vchecklib::{KeySource, TrustAnchor, Verifier};

let roots = TrustAnchor::from_pem_or_der(&std::fs::read("root-ca.pem")?)?;
let verifier = Verifier::builder().trust_anchors(roots).build()?;
let report = verifier.inspect_blocking(&input)?;
let chained = report.signature.key_source == Some(KeySource::TrustedCertificate);
```

`TrustedCertificate` means the embedded chain validates to one of your
anchors at the verification time. A chain that reaches none of them leaves the
signature check `Unknown` (`CERTIFICATE_NOT_ANCHORED`); a chain that leads to an anchor but is
broken, expired or issued by a non-CA fails the signature check. You may also
pin the signer certificate itself as an anchor. Revocation is not checked.

## Check a presentation you requested

A holder proof shows possession of a key. Whether it was made for you, in
this session, can only be decided against values you chose:

```rust
use vchecklib::{CheckId, CheckState, PresentationContext};

let expected = PresentationContext::new()
    .nonce(nonce_i_sent)
    .audience("https://verifier.example.org")
    .max_age_secs(300);
let report = verifier.inspect_blocking_with(&input, None, Some(&expected))?;
let bound = report.check(CheckId::PresentationBinding).state == CheckState::Passed;
```

`presentation_binding` passes only if the holder proof itself passed and
both the nonce and the audience match. A mismatch is a failure and makes the
verdict `Rejected`. Without a context the check is `Unknown`.

For an mdoc, pass the `SessionTranscript` of the session; the device
signature is then verified over it:

```rust
let expected = PresentationContext::new().session_transcript_cbor(&transcript_bytes)?;
```

## Reproducible verification

```rust
let verifier = Verifier::builder()
    .fixed_time(1_798_243_200)      // Unix seconds
    .clock_skew_secs(60)            // default; at most 3600
    .build()?;
```

With a fixed time and the same input, the report is identical on every
platform and in every language binding.

## Limits

Untrusted input is bounded by `Limits` (2 MiB input, nesting depth 32, 512
disclosures, 100 000 CBOR items, 8 certificates, 16 embedded credentials by
default). Change them with `VerifierBuilder::limits`.

## Bring your own crypto

Implement `CryptoProvider` (two methods: `verify` and `digest`) and pass it to
`VerifierBuilder::crypto_provider`. With `default-features = false` and no
`crypto-default`, vchecklib links no cryptographic library at all.

## JSON

`report.to_json()` returns a `serde_json::Value` and `to_json_string()` its
compact text, in the [versioned schema](../reference/report-schema.md).
The JSON contains claim values; treat it as personal data.

## Verify against a policy

`inspect` reports; `verify` decides. It needs a trust store, which says which
issuers you trust and how their claims map to attributes
([trust packs](../reference/trust-pack.md)).

```rust
use vchecklib::{
    load_trust_pack, CheckId, CredentialInput, KnownKey, Policy, PresentationContext, Verdict, Verifier,
    VerifyContext,
};

// The signer key ships with your application; the pack can be updated.
let signer = KnownKey::from_jwk_or_set_json(include_str!("pack-signer.jwk.json"))?;
let trust = load_trust_pack(&pack_bytes, &signer, last_seen_version)?;
let verifier = Verifier::builder().trust_store(trust).build()?;

let context = VerifyContext {
    // The nonce and audience of the request you sent.
    presentation: Some(PresentationContext::new().nonce(nonce).audience("https://verifier.example.org")),
    ..Default::default()
};
let report = verifier.verify(CredentialInput::text(presented), &Policy::student_eligibility(), context).await?;

match report.verdict {
    Verdict::Accepted => println!("student, per {}", report.issuer.unwrap().display_name.unwrap()),
    Verdict::Rejected => println!("rejected"),
    // Nothing failed, but something the policy needs is not established.
    _ => println!("not accepted: {}", report.check(CheckId::IssuerTrust).code.as_str()),
}
```

Persist `trust.packs()[0].version` and pass it as `last_seen_version` next
time, so an older pack cannot be replayed.

| Policy | Requires, beyond a valid credential from a trusted issuer |
|---|---|
| `Policy::student_eligibility()` | an accepted student status; a holder proof bound to your session |
| `Policy::student_institution(id)` | also: the issuer is the registration `id` |
| `Policy::student_person()` | also: a disclosed name or portrait, and `human_check_confirmed: true` in the context once a person compared it with the presenter |
| `.allow_static_credential()` | drops the holder-proof requirement, for static QR codes |

### Status lists

vchecklib never uses the network. Give the builder a resolver and the
asynchronous `verify` asks it for the status lists a credential references:

```rust
use vchecklib::{ResolveError, ResolveFuture, ResourceResolver};

struct Http(MyClient);

impl ResourceResolver for Http {
    fn fetch<'a>(&'a self, url: &'a str) -> ResolveFuture<'a> {
        // The URL comes from the credential: https only, no redirects to
        // other schemes or private addresses, bounded size and time.
        Box::pin(async move { self.0.get(url).await.map_err(|e| ResolveError(e.to_string())) })
    }
}

let verifier = Verifier::builder().trust_store(trust).resolver(Arc::new(Http(client))).build()?;
```

Or fetch yourself: `verifier.required_resources(&input, &context)` returns
the URLs, and `VerifyContext::resources` takes the bytes with their fetch
time for `verify_blocking`. A list that is missing or too old leaves
`credential_status` `unknown` and the verdict `incomplete`.

## Request a presentation (OpenID4VP)

```rust
use vchecklib::{PresentationRequest, RequestSigner, ResponseInput, Transaction, Verdict, VerifyContext};

// Once: the key and certificate that identify you to wallets
// (PKCS#8 ECDSA P-256; chain leaf first, without the root).
let verifier = Verifier::builder()
    .trust_store(store)
    .request_signer(RequestSigner::from_pem(&key_pem, &chain_pem)?)
    .build()?;

// 1. Start. The SDK picks the client identifier (x509_hash), a random nonce
//    and state, a key for the encrypted response, and the DCQL query that
//    asks only for what the policy needs.
let transaction = verifier.start_presentation(&policy, PresentationRequest {
    response_uri: format!("https://verifier.example/response/{id}"), // id: random, per request
    request_uri: Some(format!("https://verifier.example/request/{id}")),
    ..Default::default()
})?;
let url = transaction.request_url("openid4vp://");     // show as a QR code
save(id, &transaction.to_json_string());               // a secret: it holds the response key

// 2. The wallet fetches the request from your request URI.
//    Content-Type: application/oauth-authz-req+jwt
let object = verifier.request_object(&Transaction::from_json(&load(id))?, None)?;

// 3. The wallet posts its encrypted response to your response URI.
let mut transaction = Transaction::from_json(&load(id))?;
let report = verifier.verify_response_blocking(
    &mut transaction, &ResponseInput::Form(body), &policy, &VerifyContext::default())?;
save(id, &transaction.to_json_string());                // before acting on the verdict
if report.verdict == Verdict::Accepted {
    let student = &report.credentials[0].report;         // an ordinary verify report
}
```

Without a request signer, leave `request_uri` out: the request is then
unsigned and whole in the URL, which wallets that follow HAIP refuse. The
response is encrypted either way unless you set
`encrypt_response: Some(false)`.

`verify_response` (async) fetches missing status lists through the
`ResourceResolver` first. Storing the transaction again is what rejects a
replay; with several servers that store must be atomic. Details and limits:
[OpenID4VP](../reference/openid4vp.md). A complete backend, with the HTTP
endpoints around these calls, is the example
`crates/vchecklib/examples/relay_server` ([guide](../guides/wallet-testing.md)).
