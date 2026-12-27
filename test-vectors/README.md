# Test vectors

Everything here is test material. The issuer "Example University" is
fictional, and every key is public. **Never configure a key from this
directory as trusted.**

| Directory | Contents |
|---|---|
| `spec/` | Examples copied verbatim from published specifications. See [spec/PROVENANCE.md](spec/PROVENANCE.md) |
| `fixtures/` | 11 valid credentials and presentations in every supported format |
| `invalid/` | inputs that are tampered, malformed, expired, unsupported or not credentials |
| `verify/` | Student credentials for `verify`: accepted, static, expired, revoked, unregistered issuer, wrong type, ... |
| `trust/` | Trust packs: one valid signed pack, an expired one, local trust data, and packs that must not load |
| `status/` | Token Status List tokens and Bitstring Status List credentials, valid and invalid |
| `keys/` | Test keys, including private keys, used to generate the fixtures |
| `interop/` | Presentations captured from independent wallets, with their own manifest: see [interop/README.md](interop/README.md) |
| `manifest.json` | The expected result of every fixture at a fixed time |
| `tools/` | Scripts that produced the above |

## The manifest

`manifest.json` states, for each case, the input file, the keys the verifier
is given, and what must be reported at `now` (2026-12-26T00:00:00Z): verdict,
format, issuer, key source, the state and reason code of each check, claim
values, and embedded reports.

A case with `"operation": "verify"` runs `verify` instead of `inspect`. It
names the `policy` (`id`, and optionally `institution`, `allowStatic`,
`statusMaxAge`), the `trustPacks` (file, signer key files, minimum version)
and `localTrust` files, the `resources` the host is taken to have fetched
(URL, file, age in seconds) and `humanCheckConfirmed`. Its expectations can
also state `attributes`, `issuerName` and `requiredResources`.
`trustPackErrors` lists trust packs that must fail to load, with the kind of
error.

A case with `"operation": "response"` runs `verify_response`: `file` is the
body the wallet posted (form-encoded, or JSON when it starts with `{`) and
`transaction` the stored OpenID4VP transaction it answers. Its expectations
state the `verdict` and `code` of the response, whether the transaction is
used up afterwards (`transactionUsed`), and for each presented credential
its `queryId`, `index`, verdict, DCQL result (`query`), checks and, where
stated, exactly which claims the report lists (`claimIds`). Every runner also
verifies that a transaction that was used up rejects the same response
again. The fixtures are in `openid4vp/`, built by
`tools/openid4vp_fixtures.py`: the Key Binding JWT and the mdoc
SessionTranscript are computed there from the OpenID4VP specification, not
with vchecklib. Encrypted responses are made by `tools/jwe.py`: AES-GCM and
the Concat KDF are written out there (checked against the FIPS 197, GCM and
RFC 7518 test vectors when the module loads) and `openssl` does the key
agreement. `transaction-encrypted.json` and `transaction-haip*.json` contain
the private key of a response, as any stored transaction of that kind does;
`keys/verifier-es256.pem` with `keys/verifier-chain.pem` (a certificate with the DNS name `verifier.example.org`) is a request
signer.

The `response-haip-*` cases are encrypted responses to a signed request.
Those named `x5c` present a credential that carries its signer's
certificate, as HAIP 6.1 requires. Four of them use `trust/haip.json`, local
trust data that registers the issuer by a root certificate alone: with a
status list token certified under that root (`status/list-1-x5c.jwt`: valid,
revoked), with one that has no certificate (`status/list-1.jwt`) and with
one certified under another root (`status/list-1-x5c-other-root.jwt`), both
of which leave the status unknown. The fifth,
`...-other-root-key-registered`, is a control under `trust/students.pack.jwt`,
which also registers the issuer's key: the list is then accepted because
that key signed it. It shows this SDK's trust model, not a HAIP chain check.
`response-haip-post-accepted` only says that a stored transaction whose
request is fetched with POST verifies a response: the fetch itself is not
something the manifest can state, and is tested in
`crates/vchecklib/tests/openid4vp_haip.rs`.

The `response-authority-*` cases cover DCQL `trusted_authorities` of type
`aki`. Their certificates (`keys/*-aki*.der`) state an authorityKeyIdentifier,
which the older signer certificates do not; the expected key identifiers are
read from the certificates with `openssl`. `trust/pki.json` is local trust
data that registers one issuer by a root certificate alone, and
`openid4vp/query-authority*.json` are the queries the SDK must write for
such issuers.

It is the single source of expected behaviour. Three runners consume it:

- `crates/vchecklib/tests/fixtures.rs` (Rust SDK)
- `crates/vchecklib-cli/tests/cli.rs` (CLI)
- `packages/swift/Tests/VCheckLibTests/ManifestTests.swift` (Swift SDK)
  and `OpenID4VPTests.swift` for the response cases

A new binding is conformant when it passes the manifest.

## How the fixtures are made

`tools/generate_fixtures.py` builds every fixture using only the Python
standard library (its own JSON, base64url and CBOR encoding) and the
`openssl` command for keys and signatures. It shares no code with vchecklib.
An encoding mistake in vchecklib therefore cannot be copied into the
expectations.

```console
$ python3 test-vectors/tools/generate_fixtures.py
```

Existing keys are reused. ECDSA signatures are randomized, so regenerated
files differ in bytes from the committed ones while meaning the same; the
manifest expectations do not change.

## Limits of this evidence

- The mdoc fixtures follow the structures of ISO/IEC 18013-5 as understood
  by this project. They have not been cross-checked with another mdoc
  implementation. One mdoc presentation of an independent wallet is in
  `interop/`; its signatures, digests, session transcript and status
  reference verify, the latter against that issuer's list in JWT and in CWT
  form.
- No fixture comes from a production wallet or issuer. `interop/` holds
  seven responses (six presentations and one denial) of one independent
  development wallet.
- Passing the vectors of `manifest.json` shows internal consistency and
  agreement with the published examples in `spec/`. It does not show
  interoperability; `interop/` shows it for the software and the runs it
  names, and no further.
