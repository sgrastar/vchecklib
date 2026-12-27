# Design decisions

Short records of choices that are not obvious from the code. Each can be
revisited; changing one should update this file.

## D-01 Crypto backend: `ring`

**Decision.** The default `CryptoProvider` uses `ring` 0.17.

**Why.** It covers every algorithm stage 1 needs (ECDSA P-256/P-384, Ed25519,
RSA PKCS#1 v1.5 and PSS, SHA-2), builds for iOS and Android without a system
library, has a small dependency graph, and is widely reviewed.

**Alternatives.** RustCrypto crates: pure Rust and friendlier to WASM, but
more crates and a weaker constant-time story for RSA. `aws-lc-rs`: FIPS
option, heavier build (CMake, larger binary).

**Consequences.**
- `ring` is confined to `vchecklib-crypto`. The core sees only the
  `CryptoProvider` trait, so the backend can be swapped (for WASM, FIPS or
  platform crypto) without touching verification logic.
- `ring` has no point decompression, so `did:key` with compressed P-256 or
  P-384 keys is not supported. `did:key` is Ed25519 only; `did:jwk` covers EC.
- ES512, ES256K, Ed448 and RSA keys below 2048 bits are not supported.

## D-02 CBOR: `minicbor` as tokenizer, own tree and rules

**Decision.** `minicbor` decodes individual data items. vchecklib builds its
own tree that keeps the raw bytes of every node and enforces the rules.

**Why.** mdoc digests and COSE signatures are computed over exact received
bytes. A decoder that returns only values would force re-encoding, which is
precisely the mistake to avoid. Duplicate keys, indefinite lengths and
trailing data are rejected by vchecklib, not delegated.

## D-03 X.509: `x509-cert` for parsing, own path checks

**Decision.** `x509-cert` (RustCrypto `der`) parses certificates. The path
checks of D-13 are written on top of the parsed structure.

**Why.** Hand-writing a DER parser is a classic source of vulnerabilities and
is not standards logic specific to credentials. Without a trust anchor no
path validation is done: `keySource` says `embedded_certificate`, the name
source says `unvalidated_certificate`. Name constraints, policies and
revocation belong to the trust layer (stage 2).

## D-04 JSON: `serde_json` with strict wrappers

**Decision.** `serde_json` parses; a custom visitor rejects duplicate
members and enforces depth. The `float_roundtrip` feature is enabled.

**Why.** JCS (RFC 8785) requires ECMAScript number serialization, which
needs exactly parsed doubles; the default fast float parser can be off by
one unit in the last place. `serde` is used without `derive`, which keeps
`syn` and proc-macros out of the core.

## D-05 No JSON-LD processing

**Decision.** Of the Data Integrity cryptosuites, only `eddsa-jcs-2022` is
implemented. `eddsa-rdfc-2022`, `ecdsa-rdfc-2019`, `Ed25519Signature2020`
and BBS are reported as `UNSUPPORTED_CRYPTOSUITE`.

**Why.** RDF canonicalization needs JSON-LD expansion, which needs remote or
bundled contexts and a large processor. It conflicts with the I/O-free core
and the dependency policy. JCS suites sign the document as plain JSON.
`ecdsa-jcs-2019` is the natural next addition.

## D-06 Closed sets cross the FFI as strings

**Decision.** Verdict, check id, check state, reason code and the other
enumerations cross the UniFFI boundary as their stable string names. Each
language facade turns them into native enums.

**Why.** One vocabulary for JSON, Swift, Kotlin and TypeScript. Adding a
reason code does not change the FFI checksum, so it is not a binary-breaking
change. The Swift constants are generated from the Rust list.

## D-07 `inspect` rejects what definitely failed, and judges nothing else

**Decision.** A check that definitely failed — invalid signature, digest
mismatch, expiry, invalid holder proof, wrong nonce or audience, invalid
certificate chain — makes the verdict `rejected`. So does a rejected
credential inside a presentation. Claims of a credential that parsed are
still listed, each with its `integrity`. Checks that are merely `unknown`
(no key, no trust anchor, no session values) leave the verdict `inspected`.

**Why.** The specification lists "bad signature, expired, clear mismatch"
under `rejected`, and the CLI exit code follows the verdict: a script that
runs `vchecklib inspect file && deploy` must not continue on a forged
credential. An earlier draft of this implementation returned `inspected`
with a failed check, to keep "could not be processed" apart from "processed
and found bad"; the `format` check already makes that distinction
(`format: failed` means the input did not parse).

**What `inspected` still does not mean.** It means nothing failed. It does
not mean the issuer is trusted, the credential is unrevoked, or that every
check passed: `issuer_trust` is always `not_run`, and signature or holder
checks may be `unknown`. There is no `is_valid` helper anywhere in the API.

## D-13 Trust anchors validate a chain; they do not decide trust

**Decision.** A caller may supply X.509 trust anchors. An embedded chain
that validates to one is reported with `keySource: trusted_certificate`; a
chain that leads to an anchor but breaks a path rule fails the issuer
signature check; a chain that reaches no anchor leaves the check
`unknown / CERTIFICATE_NOT_ANCHORED`, and the claims `unverified`.
`issuer_trust` stays `not_run`.

**Anchors are mandatory once configured.** Without any anchor an embedded
certificate is used as a key container and the signature check can pass
with `keySource: embedded_certificate`. A caller who configures anchors has
said which certificates count, so a certificate outside them no longer
passes; otherwise a forger's self-signed certificate would give the same
`passed` as a certified one. A key supplied with `KnownKey` still verifies
such a credential: it is the caller's own statement about that key.

**Why.** Path validation answers "does this key belong to a certificate my
root issued", which is a fact about the signature's key, the same kind of
fact as `caller_supplied`. Whether that root is the right authority for this
credential type, and whether the certificate is revoked, are policy and
status questions that belong to `verify`.

**Precedence.** A chain failure is reported even if a key the caller
supplied would verify the signature: the credential presents a certificate
that the caller's own anchors refute.

**What is validated.** The path from the leaf to the first embedded
certificate that is an anchor or was issued by one. Certificates after that
point are not on the path and are ignored. When several anchors issued it
(a renewed root), any anchor that yields a valid path is enough. When none
does, the most definite problem is reported (invalid chain, then expired,
then not yet valid, then unsupported), so the order of the anchors does not
matter. For a W3C presentation signed with a certificate the same rules
apply to the holder proof, and the result is recorded on `holder_binding`.

**Not done.** Revocation, name constraints, policy processing and the ISO
18013-5 IACA certificate profile. A critical extension outside the handled
set, on a path certificate or on the anchor, makes the chain
`unknown / CERTIFICATE_CHAIN_UNSUPPORTED`, never valid.

## D-14 Session values are the caller's, per call

**Decision.** The expected nonce, audience, maximum proof age and mdoc
SessionTranscript are passed with each `inspect` call as a
`PresentationContext`. They are never taken from the presentation, and never
applied to credentials embedded in it. `presentation_binding` is `passed`
only when the holder proof passed and both nonce and audience (or the
SessionTranscript, for mdoc) match.

**Why.** A presentation that states its own nonce proves nothing about
replay. With only one of nonce and audience supplied the check stays
`unknown`: a matching nonce alone does not show the proof was made for this
verifier. A maximum age alone bounds the age of the proof (too old fails)
and establishes no binding.

**Not done.** Remembering nonces. Using each nonce once is the caller's job.

## D-08 Keys a credential brings along are not issuer keys

**Decision.** `jwk`, `jku` and `x5u` headers are ignored. An `x5c` leaf and a
DID-derived key are used, but labelled by `keySource`, and a DID key that does
not match the stated issuer yields `unknown`, not `passed`.

**Why.** Anyone can sign with a fresh key and attach it. Verifying against it
establishes integrity from that key holder, nothing more.

## D-11 Values that cannot be shown as signed are refused

**Decision.** A JCS-signed document containing an integer a double cannot
represent exactly is not verified (`MALFORMED_PROOF`). CBOR maps whose keys
would collide as JSON member names are reported as a list of entries.

**Why.** JCS signs numbers as IEEE 754 doubles, so `9007199254740993` and
`9007199254740992` produce the same signature input. Verifying one and
displaying the other would let an attacker change a signed identifier
without breaking the proof. The same reasoning applies wherever the report's
representation is lossier than the signed bytes.

## D-12 A holder proof is only as good as the key's provenance

**Decision.** For SD-JWT VC, `holder_binding` is `passed` only when the
Key Binding JWT verifies with `cnf.jwk` *and* the issuer signature covering
`cnf` verified. Otherwise it is `unknown / HOLDER_KEY_NOT_AUTHENTICATED`.

**Why.** Without the issuer signature anyone can mint a credential, put
their own key in `cnf` and sign a matching Key Binding JWT.

## D-09 Panics unwind

**Decision.** The release profile does not set `panic = "abort"`.

**Why.** The core is written not to panic on any input, and the fixtures and
limits exercise that. Should a defect remain, UniFFI converts an unwinding
panic into a thrown error in Swift and Kotlin instead of terminating the host
application. The cost is a slightly larger binary.

## D-10 SD-JWT VC is pinned to a draft

**Decision.** SD-JWT VC follows `draft-ietf-oauth-sd-jwt-vc-22`; the SD-JWT
layer follows RFC 9901. The report states the profile as
`sd-jwt-vc-draft-22`.

**Why.** SD-JWT VC is not yet an RFC. Pinning and naming the revision makes
behaviour reproducible; `typ: vc+sd-jwt` from earlier drafts is reported as
`UNSUPPORTED_LEGACY_VC_SD_JWT` instead of being guessed at.

## D-15 `--require-signature` asks for a key the caller vouches for

**Decision.** With `--require-signature` the CLI exits with 2 when nothing
failed but the issuer signature (of every credential, for a presentation)
was not verified with `keySource` `caller_supplied` or `trusted_certificate`.
The report and its verdict are unchanged. Exit codes 1 (`rejected`) and 3
(`unsupported`) take precedence, and a presentation that contains no
credential does not satisfy the requirement.

**Why.** Exit code 0 means "nothing failed", which a credential without any
usable key also satisfies. A script needs a way to demand more. A signature
that verifies with a key the credential itself brings along (an unanchored
certificate, a `did:key`) is not accepted for this purpose: anyone can sign
with a fresh key and attach it. Exit code 2 is the one reserved for
"a required fact could not be established" (`incomplete`).

**Not a policy engine.** This is one fixed requirement of the command-line
tool. Library callers read the checks; real policies arrive with `verify`.

## D-16 `verify` trusts the trust store and nothing else

**Decision.** `verify(input, policy)` runs `inspect` with the keys and
certificates of the trust store only. Known keys and trust anchors
configured for `inspect` are not used, and a certificate chain that reaches
no registered certificate leaves the signature `unknown`. After inspection,
`verify` identifies which registration the verifying key belongs to and
evaluates issuer trust, status and the profile against that registration.

**Why.** Two sources of trust invite the mistake of accepting a credential
because a debugging key was configured. Attribution is by key material, not
by the issuer name the credential states: keys are scoped to
`credentialIssuer`, a certificate registered for one issuer does not vouch
for a credential naming another, and a DID is trusted only when a
registration names it.

**Verdict.** Any failed check gives `rejected`. `accepted` requires format,
issuer signature, claim integrity, time validity, issuer trust and profile
match to be `passed`, holder and presentation binding too unless the policy
allows a static credential, the human check when the policy has one, and a
status that is `passed` or absent. Everything else is `incomplete`.
`unknown` never counts as success.

## D-17 Trust packs are signed JWS, verified with caller-supplied keys

**Decision.** A trust pack is a compact JWS (`typ:
vchecklib-trust-pack+jwt`) over a JSON payload ([format](../reference/trust-pack.md)).
The caller supplies the signer keys and the minimum acceptable version.
Signed packs must expire. Unsigned data can be loaded separately as local
trust.

**Why.** JWS needs no new parser or dependency. Rollback protection needs
state, and the core has none: the host persists the last version. A pack that
does not load is a configuration error, never a smaller trust store.

**Rejected.** Fetching packs or their keys over the network from the core;
trust-on-first-use of a pack key; executable policy in packs.

## D-18 Status lists are supplied by the host, signed by the same issuer

**Decision.** `verify` evaluates IETF Token Status List (draft 22; the
reference in a JWT, an SD-JWT or the MSO of an mdoc; the token in JWT or CWT
form, whichever the host was served) and W3C Bitstring Status List v1.0
(one bit per entry). The core never
fetches: `required_resources` names the URLs, the host fetches them and
passes bytes with a fetch time. A list counts only if it is signed by the
registration that issued the credential. Freshness is bounded by the list's
own expiry and `ttl` and by the policy (`status_max_age_secs`, one day by
default). Only `https` URLs are requested.

**Why.** The URL comes from the credential and is attacker-controlled until
the signature is verified; the host owns the network policy. Requiring the
same registration to sign the list keeps a credential from pointing at a
list of its author's making. A list that is missing, stale, unsigned or
undecodable yields `unknown`, so a network failure can produce `incomplete`
but never `accepted`.

**Dependency.** `miniz_oxide` (no further dependencies beyond `adler2`)
decompresses the lists with an output limit (`max_status_list_bytes`, 4 MiB).
The GZIP container, including its CRC-32 and length trailer, is parsed in
the core. Writing DEFLATE ourselves was rejected as needless risk.

**Not done.** Status list aggregation, a Status List Token secured with a
MAC, the `identifier_list` of an mdoc, the `certificate` an mdoc may carry
in its reference (the list must be signed by a key, or under a certificate, that the trust
store registers for the issuer), multi-bit Bitstring entries, and a Bitstring list issued by a party other
than the credential's issuer.

## D-19 Student policies read attributes through profiles

**Decision.** Three built-in policies: `student.eligibility`,
`student.institution` and `student.person`. They read normalized attributes
(`studentEligibility`, `validUntil`, `fullName`, `portrait`) that a profile in
the trust pack maps to claims per issuer and credential type. Only claims
with `integrity: verified` are read; an undisclosed claim is
`REQUIRED_CLAIM_NOT_DISCLOSED` (`unknown`), not a mismatch.

**Why.** Issuers name claims differently; the mapping belongs with the party
that vouches for the issuer. Reporting attributes only for a trusted issuer
keeps a self-issued credential from populating fields a user interface might
show as established.

**Holder binding.** Required by default, with session values (nonce and
audience, or a SessionTranscript). `allow_static_credential` drops the
requirement for static credentials such as a printed QR code. The two
checks are then no longer required; the report keeps what `inspect` found
(`unknown` for a bound key without a proof, `not_applicable` for a W3C
credential without holder binding).

**Human check.** `student.person` cannot be satisfied by software. The caller
states that a person compared the disclosed name or portrait with the
presenter; the report records `HUMAN_CHECK_CONFIRMED` as the caller's claim.

## D-20 `verify` takes one credential

**Decision.** A W3C presentation or a multi-document mdoc response is
answered with `unsupported / VERIFY_PRESENTATION_UNSUPPORTED`. SD-JWT VC
with a Key Binding JWT and an mdoc response with one document are single
credentials and are verified.

**Why.** Deciding which of several credentials answers which requirement is
the job of the presentation protocol (OpenID4VP with DCQL), which is the next
part of stage 2. Guessing here would let an unrelated credential in a
presentation satisfy a policy.

## D-21 (superseded by D-27) OpenID4VP without private keys

The first OpenID4VP stage did neither of the two things that need a private
key: signing a request object and decrypting a `direct_post.jwt` response.
That kept the specification's "a verifier-only library holds no private
keys" intact, at the cost of HAIP wallets: HAIP requires both.

## D-22 A transaction answers one response; the host persists that

Replay protection needs state, and the core has none. The state is made
explicit instead: a `Transaction` value that `verify_response` marks as
used. The host stores it before and after. A second response to a used
transaction is rejected with `TRANSACTION_ALREADY_USED`.

- The transaction is used up by any response that belongs to it, whether
  accepted or not: a nonce is for one presentation.
- A response with another `state` does not use it up, so an attacker who
  does not know the state cannot burn a transaction.
- `response_required_resources` does not use it up, so status lists can be
  fetched before the one verification.

Alternative rejected: a nonce store inside the SDK. It would be storage, and
it would not work across processes.

## D-23 One bad presentation rejects the response

The verdict of a response is `rejected` as soon as one presented credential
is rejected or does not match its query, even if another presentation would
satisfy the request. A wallet that sends a forged credential next to a good
one is not a wallet to accept anything from, and "which of them counted" is
a question an application should not have to ask.

Missing required credentials are also `rejected`: the wallet is required to
answer every required credential set or to return an error.

## D-24 The default DCQL query follows from the policy and the trust pack

Without a query from the caller, the request asks for the claims behind the
profile attributes the policy evaluates, for every SD-JWT VC or mdoc
credential type the trust packs register, and for nothing else. Optional
attributes become `claim_sets` alternatives rather than extra required
claims, and the smallest alternative comes first, because a wallet returns
the first one it can satisfy (OpenID4VP 6.4.1). The stated end of
enrolment is therefore only disclosed by a wallet that cannot or will not
answer with less; the policy accepts the credential's own expiry instead.
The generated query passes the same validation as a query the caller
wrote, so a stored transaction can always be read back.

The query is stored in the transaction and the response is checked against
it, so a wallet that discloses less than was asked is caught by
`DCQL_CLAIM_MISSING`, not only by the policy.

## D-25 W3C formats are not accepted in a response

`jwt_vc_json` and `ldp_vc` are presented inside a W3C Verifiable
Presentation, and `verify` evaluates one credential (D-20). They are
reported as `DCQL_FORMAT_UNSUPPORTED`. The two formats HAIP names are
supported.

## D-26 The request and the policy both have to be satisfied

A presentation is checked against the policy (by `verify`) and against the
credential query it answers. Neither replaces the other. In particular the
query's `require_cryptographic_holder_binding`, true by default, is enforced
on the response even when the policy allows static credentials: the wallet
was asked for a proof, and OpenID4VP 8.6 requires the verifier to check it.
A static credential is accepted only when the query said a proof is not
needed and the policy allows it; such a request must carry a `state`
(OpenID4VP 5.3), which is then the only thing that ties the response to the
request.

A presentation with no proof at all fails the query. A proof that is
present but not verified leaves the query result `unknown`, so that an
issuer missing from the trust pack still yields `incomplete` rather than
`rejected`.

Report claims are not a copy of the credential: an SD-JWT VC's `iss`,
`exp`, `vct`, `cnf` and `status` are reported elsewhere. A query that asks
for them is refused when the request is made, instead of failing every
response with `DCQL_CLAIM_MISSING`.

## D-27 The SDK makes and stores the response encryption key

Decision of the project owner, 2026-12-26, with the stated priority that the
SDK be easy to adopt: encrypted responses and signed requests are part of
the SDK, and the response decryption key is generated by the SDK and stored
in the transaction.

- **Encryption key.** One P-256 key pair per request, made by the crypto
  backend, stored in the transaction JSON (`responseEncryptionKey`). The
  host stores one object, as before, and calls the same two functions. The
  alternative (the host supplies and guards a key, or implements a decrypt
  callback) would put key handling into every integration.
- **What this costs.** The transaction is now a secret with a short life:
  reading it before the response arrives allows decrypting that response.
  It never allowed forging one, and still does not. The private key is
  redacted from `Debug` output, never appears in a report or a request, and
  the CLI writes the file with mode 0600 (on Unix; elsewhere with the
  platform's default permissions). The private half is dropped from the
  transaction when a response is evaluated, so a used transaction decrypts
  nothing. Forward secrecy is per request: a key is used for one response.
- **Signing key.** Long-lived and the verifier's identity, so it is the
  host's: handed over as PKCS#8 and held in memory by the `Verifier`. It is
  not stored by the SDK. HSM-backed signing is not offered; a host that
  needs it can sign `request_parameters` itself.
- **A second crypto dependency.** `ring` only has ephemeral ECDH keys that
  cannot be stored. `p256` (RustCrypto, pure Rust, no `unsafe` in the
  crate) is added to `vchecklib-crypto` for key generation and the ECDH
  step alone; AES-GCM, SHA-256 and ES256 signing stay with `ring`. The
  `CryptoProvider` trait gained four methods with defaults that refuse, so
  a custom backend that only verifies keeps working.
- **Defaults follow HAIP.** Encryption is on unless turned off. With a
  signer, the client identifier is `x509_hash`. `A128GCM` is offered next
  to `A256GCM` because HAIP obliges verifiers to support both.
- **Order of checks.** Decryption comes before the `state` check and never
  marks the transaction as used: anyone can post undecryptable bytes to a
  response URI, and that must not cancel a pending request.

## D-28 `trusted_authorities`: a filter for the wallet, never a trust decision

OpenID4VP 6.1.1 lets a query name the authorities that certify acceptable
issuers; HAIP obliges wallets to understand the type `aki`.

- **Written by default, from the trust store.** Integrators already state
  whom they trust in a trust pack; asking them to repeat it as key
  identifiers would be a second place to get wrong. The value is the
  subject key identifier of a registered CA, or the authority key
  identifier of a pinned signer certificate.
- **Only when it cannot exclude a trusted issuer.** An issuer registered
  with a JWK or a DID has no authority to name, and a certificate without
  the extension has no value to give. One such issuer for a kind of
  credential and the member is left out for it: a request that is less
  specific is better than one that makes a wallet hide an acceptable
  credential.
- **What the default assumes.** A CA's subject key identifier is written
  on the assumption that the certificates it issues name it (RFC 5280
  requires that of a CA; path validation does not check it). A PKI that
  breaks the rule gets requests its credentials cannot answer, and has to
  switch the member off. The alternative, off by default, would leave
  conforming PKIs, which is what HAIP ecosystems are, without the filter
  unless every integrator finds the switch.
- **Checked on the response, against validated certificates only.** The
  identifiers are taken from the path `validate_chain` accepted. An mdoc
  `x5chain` is in the unprotected header, so reading identifiers from
  certificates that were not validated would let anyone add a certificate
  that "matches".
- **A mismatch is `failed`.** The credential is authentic and its issuer
  trusted, and it is still not what the request asked for, like a
  credential of another type.
- **Other types do not decide.** `etsi_tl` and `openid_federation` need
  network resolution and trust frameworks the SDK does not have. They are
  sent as given, and the check passes with a note, because the trust store
  has already decided about the issuer. Reporting `unknown` would make
  every such query unusable without making anything safer.

