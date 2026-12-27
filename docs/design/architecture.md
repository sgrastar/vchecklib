# Architecture and design

This document describes vchecklib as implemented at roadmap stage 1
(Universal Inspector). It is the design reference for contributors and for
authors of language bindings. The product specification is a
planning document that is not part of this repository; where this document
and the specification differ, the difference is listed in [roadmap-status.md](../roadmap-status.md).

## 1. Goals that shape the design

1. **Never overstate.** A report must not say more than what was established.
   Every design choice below serves this.
2. **Own the standards logic.** Format parsing, signing-input construction and
   verification rules are implemented here, so that their behaviour is
   inspectable and consistent across formats.
3. **No I/O in the core.** Determinism, portability (iOS, Android, future
   WASM) and auditability all follow from this.
4. **One core, many languages.** Bindings convert types. They contain no
   verification logic.
5. **Small dependency graph.** See the [dependency policy](../dependencies/policy.md).

## 2. Components

```
            Swift app                Kotlin app (planned)      React Native (planned)
                |                           |                          |
        VCheckLib (Swift)          vchecklib-android            TurboModule -> Swift/Kotlin
                |                           |
                +------- UniFFI contract: crates/vchecklib-ffi -------+
                                            |
   vchecklib CLI ------------------ vchecklib (facade crate) ------------- Rust applications
                                      |                 |
                              vchecklib-core     vchecklib-crypto (ring)
                              (no I/O, no crypto backend, no clock)
```

| Crate | Role | May depend on |
|---|---|---|
| `vchecklib-core` | Types, format router, format adapters, JOSE/COSE/CBOR/JCS, report | serde, serde_json, base64, minicbor, x509-cert |
| `vchecklib-crypto` | `RingProvider`: the default `CryptoProvider` | core, ring, p256 (ECDH with a stored key only) |
| `vchecklib` | The one public Rust crate: `Verifier`, builder, clock, re-exports | core, crypto |
| `vchecklib-cli` | `vchecklib` binary | facade only |
| `vchecklib-ffi` | UniFFI surface for Swift and Kotlin | facade only |

Dependency direction is strictly downward: FFI -> facade -> core. The CLI and
the FFI crate use only the public facade API, which keeps the facade honest:
anything the reference tools need, third parties can also do.

The specification sketches more crates (`vchecklib-jose`, `vchecklib-cose`,
one per format). They are modules of `vchecklib-core` today, behind Cargo
features, as the specification itself recommends ("start as internal modules,
split when dependencies or tests require it").

### Module map of `vchecklib-core`

| Module | Responsibility |
|---|---|
| `inspect` | Input classification, routing, verdict finalization |
| `report` | `Report`, `Check`, `ReasonCode`, JSON serialization, `ReportBuilder` |
| `crypto` | `CryptoProvider` trait, `PublicKey`, algorithm enums. No implementation |
| `keys` | `KnownKey`, key candidate collection, `verify_any` |
| `json` | Strict JSON: duplicate members, depth limit, no trailing data |
| `b64` | Strict base64url (no padding, canonical trailing bits) |
| `jose` | JWK parsing, compact JWS parsing, algorithm mapping |
| `jcs` | RFC 8785 canonicalization (`w3c-di`) |
| `did` | Offline `did:key` and `did:jwk` |
| `x509` | Leaf certificate parsing: public key and display fields only (`x509`) |
| `time` | RFC 3339 parsing and formatting |
| `limits` | Resource limits |
| `formats::sd_jwt` | SD-JWT VC |
| `formats::jwt_vc`, `formats::w3c_model` | W3C VC 1.1 JWT, VC 2.0 JOSE, shared data model view |
| `formats::data_integrity` | Data Integrity, `eddsa-jcs-2022` |
| `formats::cbor`, `formats::cose`, `formats::mdoc` | Deterministic CBOR tree, COSE_Sign1, ISO mdoc |
| `formats::common` | The single place where signature, integrity, time and status results are recorded |
| `conformance` | Hidden hooks used by the specification-vector tests |

## 3. The I/O-free core

`inspect(input, options, crypto) -> Report` is a pure function of its
arguments.

| Environmental fact | How the core gets it |
|---|---|
| Current time | `InspectOptions::now`, Unix seconds, supplied by the facade from a `Clock` |
| Cryptography | `&dyn CryptoProvider` (`verify`, `digest`) |
| Issuer keys | `InspectOptions::known_keys`, or key material inside the credential |
| Network | None. A URL in the input is reported as `INPUT_IS_URL`, never fetched |
| Randomness | Not needed for verification |

Consequences:

- `async fn inspect` in the facade completes without awaiting anything and
  needs no runtime. It exists so that the signature is already right when
  `verify` starts resolving trust and status through a host-supplied resolver.
- Header parameters that point elsewhere (`jku`, `x5u`) are never followed,
  and a `jwk` header is never used as the verification key: a key supplied by
  the party that produced the signature proves nothing.

## 4. Inspection pipeline

```
bytes / text
   |  size limit, UTF-8, trim
   v
classify --------------------> URL / presentation request / JWE / unknown  -> unsupported
   |  (JSON object | "~" SD-JWT | compact JWS | CBOR, also as base64url or hex)
   v
format adapter
   |  1 parse strictly            failure -> rejected (malformed) or unsupported (revision, typ, alg)
   |  2 collect key candidates    known keys, x5c / x5chain (validated to a trust anchor if given), did:key, did:jwk
   |  3 verify issuer signature   over the exact received bytes
   |  4 verify claim integrity    disclosure digests / MSO value digests / signature coverage
   |  5 evaluate validity period  against `now` with clock skew
   |  6 holder proof              KB-JWT, VP signature (cryptographic part only)
   |  7 extract claims            each tagged verified / unverified / failed
   v
finalize verdict -> Report (always 10 checks)
```

Classification is by structure, never by trial parsing, so one input cannot
be read as two formats. A format that is compiled out is still classified and
reported as `FORMAT_NOT_ENABLED`.

Presentations (`jwt_vp_json`, `vp+jwt`, `ldp_vp`, a multi-document
`DeviceResponse`) produce a container report whose `embedded` array holds one
full report per contained credential. The container's `issuer_signature` is
`not_applicable / SEE_EMBEDDED_CREDENTIALS`.

## 5. Report semantics

### 5.1 Verdict

| Verdict | Meaning | Produced by `inspect` |
|---|---|---|
| `inspected` | The input was parsed and no check failed; its contents and the outcome of each check are reported. **No acceptance decision was made**, and checks may be `unknown` | yes |
| `unsupported` | Not a supported format, revision, `typ` or algorithm. No claims are reported | yes |
| `rejected` | The input is malformed (`format: failed`, no claims), or it parsed and a check definitely failed: bad signature, digest mismatch, expiry, invalid holder proof, wrong nonce, invalid certificate chain. Claims of a parsed credential are listed with their `integrity` | yes |
| `incomplete` | A required fact could not be established | no (`verify`) |
| `accepted` | Every requirement of a policy holds | no (`verify`) |

`inspected` is not acceptance. It says that nothing failed, not that
everything was established: without the issuer key the signature check is
`unknown` and the verdict is still `inspected`. Callers must read the checks.
A presentation is `rejected` when a credential inside it is.
Invariants enforced by the tests for every fixture:

- `inspect` never returns `accepted`.
- Claims are present only when the `format` check passed.
- A failed check always means `rejected`; `inspected` never contains one.
- `presentation_binding` is `passed` only if `holder_binding` is.
- A claim is `verified` only if the issuer signature check passed *and* the
  integrity check covering that claim passed.
- A passed issuer signature always names its key source.
- For a single credential, `holder_binding` is `passed` only if the issuer
  signature is.

These are asserted for every manifest case and, recursively, for every
embedded report.

### 5.2 Checks

Every report contains all ten checks in a fixed order.

| Check | Question | At stage 1 |
|---|---|---|
| `format` | Is this a supported credential format, well formed? | evaluated |
| `issuer_signature` | Does the issuer's signature verify, and with whose key? | evaluated |
| `disclosed_claims_integrity` | Are the presented claims the ones the issuer signed? | evaluated |
| `time_validity` | Is `now` within the stated validity period? | evaluated |
| `issuer_trust` | Is the issuer one the verifier trusts for this purpose? | always `not_run` |
| `credential_status` | Is it revoked or suspended? | never retrieved: `not_run / STATUS_NOT_CHECKED` or `not_applicable / STATUS_NOT_PROVIDED` |
| `presentation_binding` | Was this presentation made for this request (nonce, audience, mdoc session)? | evaluated against a `PresentationContext`; `unknown` without one |
| `holder_binding` | Did the holder prove possession of the bound key? | cryptographic part evaluated |
| `profile_match` | Does it satisfy the selected profile? | `not_applicable` |
| `human_check` | Was a requested human comparison done? | `not_applicable` |

| State | Meaning |
|---|---|
| `passed` | Established |
| `failed` | Established to be false |
| `unknown` | Evaluated, but the answer could not be established (for example, no key) |
| `not_applicable` | Does not apply to this credential or operation |
| `not_run` | Not evaluated by this operation |

`unknown` and `not_run` are never folded into `passed`. A consumer that needs
a yes/no answer must decide explicitly how to treat each of them; `verify`
will do that through a policy.

### 5.3 Where the verification key came from

A valid signature means little without knowing whose key verified it.
`signature.keySource` states it:

| `keySource` | Meaning | What `SIGNATURE_VALID` proves |
|---|---|---|
| `caller_supplied` | A `KnownKey` matched | Signed by a key the caller vouches for. Tied to the stated issuer only if the key was scoped with `for_issuer` |
| `embedded_certificate` | Leaf of `x5c` / `x5chain` | With no trust anchors configured: integrity only, the chain was not validated. With anchors configured and none reached: nothing, the check is `unknown / CERTIFICATE_NOT_ANCHORED` |
| `trusted_certificate` | Leaf of `x5c` / `x5chain` whose chain validates to a caller-supplied trust anchor | Signed by a key certified under that anchor. Revocation is not checked |
| `did_key`, `did_jwk` | Derived from the issuer DID | Signed by the controller of that DID; the DID itself is untrusted |

When a DID-derived key verifies the signature but the credential names a
different issuer, the result is `unknown / SIGNATURE_VALID_KEY_NOT_BOUND_TO_ISSUER`
rather than `passed`.

The issuer display name follows the same rule through `issuer.nameSource`
(`self_asserted` or `unvalidated_certificate`). No name in a stage 1 report is
vouched for by a trust source.

### 5.4 Reason codes

Each check carries one `ReasonCode`. Codes are stable strings; they are
added, never renamed or reused. `detail` is a developer-oriented English
sentence, not stable and not meant for end users. It never contains claim
values. See the [reference](../reference/reason-codes.md).

## 6. Strict parsing

Lenient parsing is where verifier bugs come from: two parsers that disagree
about one input let an attacker show different content to the signature
check and to the user. vchecklib therefore rejects, rather than repairs:

- JSON with duplicate member names, trailing data or excessive nesting;
- base64url with padding, non-alphabet characters or non-zero trailing bits;
- JWS with a `crit` header (no extension is understood, which also excludes
  unencoded payloads); only the compact serialization is read;
- CBOR with indefinite lengths, duplicate map keys or trailing bytes
  (non-minimal integer encodings are tolerated: digests and signatures are
  computed over the received bytes, so they cannot cause a disagreement);
- SD-JWT disclosures that are unreferenced, duplicated, collide with an
  existing claim, or disclose a claim that must not be selectively
  disclosable (`iss`, `exp`, `cnf`, `vct`, ...).

Signatures are always verified over the bytes that were received, never over
a re-serialization. For mdoc, value digests are computed over the original
`IssuerSignedItem` bytes including the tag 24 wrapper.

## 7. Facade

`Verifier` holds a crypto provider, a clock, known keys, limits and the clock
skew tolerance. It is `Clone + Send + Sync`; one instance can serve the whole
process. `VerifierBuilder::build` is the only fallible configuration step.

Errors (`VerifierError`) are reserved for a verifier that cannot run. A
problem with a credential is never an `Err`.

## 8. Language bindings

See the [FFI contract](ffi-contract.md). In short: closed sets cross the
boundary as their stable string names, records mirror the JSON schema, and
every binding runs the same fixture manifest as the Rust tests.

## 9. Testing strategy

| Layer | What it shows |
|---|---|
| Unit tests in the core | Parsers and canonicalizers against edge cases |
| Specification vectors | Agreement with examples published in RFC 7515, RFC 8037, RFC 9901 and W3C vc-di-eddsa |
| Fixture manifest (330 cases, 116 of them for `verify` and 106 OpenID4VP responses; 10 trust packs that must not load) | End-to-end behaviour, including the cases that must not come out as `inspected` or `accepted`, plus invariants on every report |
| Same manifest from Swift and through the CLI | Bindings agree with Rust |
| Feature matrix | Each format builds and passes alone |
| Dependency gate | No forbidden crate enters a shipped graph |

Fixtures are produced by a Python script that uses only the standard library
and the `openssl` command line tool. It shares no code with vchecklib, so an
encoding mistake in the implementation cannot be mirrored into the
expectations. Interoperability is shown only by the responses of one
independent wallet in `test-vectors/interop/`; see the roadmap status.

## 10. Extending

Adding a format means: a module under `formats/` behind a Cargo feature, a
branch in `inspect::classify` and `dispatch`, fixtures with manifest entries,
a row in the coverage matrix. Results must be recorded through
`formats::common` so that states and reason codes stay uniform.

`CryptoProvider`, `Clock` and `ResourceResolver` are the extension points
today. Trust comes from data (trust packs) rather than a `TrustProvider`
trait, and the three student policies are built in; a general
`PolicyEvaluator` is not part of this release.

## 11. Verify

`verify` (modules `verify`, `verify_status`, `trust`, `status`) is a layer
over `inspect`, not a second pipeline:

```text
TrustStore ──► keys + certificates, each remembering its registration
                    │
input ──► inspect (trust-store keys only, unanchored chains are unknown)
                    │  report + which key verified + status reference
                    ▼
   issuer_trust      which registration owns the key; is it registered for this type?
   credential_status status list supplied by the host, signed by the same registration
   profile_match     attributes from verified claims through the registration's profile
   human_check       the caller's statement, when the policy asks for it
                    ▼
   verdict           failed → rejected; all required passed → accepted; else incomplete
```

The core stays I/O-free. `required_resources` returns the status list URLs a
credential needs; the facade's asynchronous `verify` passes them to the
host's `ResourceResolver` and calls the core again with the bytes. Without a
resolver nothing is fetched and the status check stays `unknown`. A plain
GET is enough: a Token Status List is read in JWT or in CWT form, whichever
the server sends.
[Decisions D-16 to D-20](decisions.md) give the reasons;
[trust packs](../reference/trust-pack.md) describe the data.

## 12. OpenID4VP

Two more modules of the core, still without I/O:

- `dcql` parses and validates a DCQL query, writes it back as JSON, and
  compares the report of a presented credential with a credential query.
- `openid4vp` holds `Transaction` (the values of one request, serializable),
  writes the request parameters and URLs, parses a response (form or JSON),
  and runs `verify` once per presentation with the nonce, audience and mdoc
  SessionTranscript of the transaction.

`verify_response` returns a `ResponseReport`: its own verdict and reason
code, and the unchanged `verify` report of each presentation. Nothing about
`verify` changed to make this work; a response is a set of `verify` calls
plus the checks that only a request can supply. The facade adds the random
nonce and state (`ring`'s system random source) and the resolver loop.
`openid4vp_keys` holds the two keys of a HAIP-style request: the response
encryption key (JWE compact parsing, Concat KDF) and the request signer
(JWS assembly, `x509_hash`). The arithmetic is the `CryptoProvider`'s:
P-256 key generation, ECDH, AES-GCM and ES256 signing are four trait
methods with refusing defaults, so the core still contains no cryptography
and a verify-only backend still works.
See [OpenID4VP](../reference/openid4vp.md) and decisions D-22 to D-27.
