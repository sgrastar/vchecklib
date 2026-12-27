# Security model

## What vchecklib is trusted to do

Given a credential, a time and optionally keys, state truthfully which
properties were established. The main risk is not a crash; it is a report
that says more than is true.

## What an `inspect` report does and does not prove

| A report can establish | A report cannot establish |
|---|---|
| The credential is well formed in a supported format | That the issuer is who it claims to be |
| The signature verifies with a specific key, and where that key came from | That the issuer is authorized to issue this kind of credential |
| The presented claims are the ones under that signature | That the credential has not been revoked |
| The verification time is within the validity period | That the presenter is the legitimate holder |
| A holder proof was made with the bound key | That the presenter is the person the credential describes |
| With the session values you supply: the holder proof is bound to your nonce and audience, or to your mdoc session | That a nonce is used only once: remembering nonces is your job |

`inspect` is an analysis tool. **Do not grant access, a discount or any
benefit on the basis of `verdict == inspected`.** Acceptance requires issuer
trust and status: use `verify`.

Without `verify`, the single safe pattern for a real decision is: supply the issuer key
yourself (`KnownKey`, scoped to that issuer with `for_issuer`), require `issuer_signature == passed` with
`keySource == caller_supplied`, require `disclosed_claims_integrity` and
`time_validity` to be `passed`, for a presentation require
`presentation_binding == passed` against a fresh nonce of your own, and
accept that revocation is not covered.

## Threats and mitigations

| Threat | Mitigation |
|---|---|
| Forged or altered credential | Signature verified over received bytes; claim integrity is a separate check; claims are tagged `verified` only when both pass |
| Self-signed credential with an attached key | `jwk`, `jku`, `x5u` headers ignored; `x5c` and DID keys labelled by `keySource`; a DID key not matching the stated issuer gives `unknown` |
| Algorithm confusion (`none`, HMAC with a public key) | Unsigned and MAC algorithms are refused outright; the key type must match the algorithm |
| Parser differential (duplicate keys, lax base64, re-encoding) | Strict JSON, strict base64url, strict CBOR; no re-serialization before verification |
| SD-JWT disclosure injection or claim overwrite | Unreferenced, duplicate and colliding disclosures fail the integrity check; protected claims cannot be disclosed selectively |
| mdoc element substitution | Digest of every presented element checked against the signed MSO; `docType` cross-checked |
| Format confusion | Classification by structure; `typ` enforced; legacy and ambiguous types refused; a `vc` claim under a foreign `typ` is not read as a credential |
| Holder proof with an unauthenticated key | SD-JWT `holder_binding` passes only when the issuer signature covering `cnf` verified |
| Signed value differs from displayed value | JCS documents with integers beyond 2^53 are refused; colliding CBOR map keys are kept as entries, not merged |
| Replayed presentation | `presentation_binding` passes only against a caller-supplied nonce and audience, or an mdoc SessionTranscript covered by the device signature |
| Certificate issued by a non-CA, expired or mis-chained certificates | Path validation against caller-supplied trust anchors; a chain that breaks a rule fails the signature check |
| Scripts that only read the exit code | A definite failure makes the verdict `rejected` and the CLI exit code 1 |
| Key of one issuer verifying another issuer's credential | Known keys can be scoped to an issuer identifier |
| Critical extensions silently ignored | Any `crit` header makes the credential unsupported |
| Resource exhaustion | Limits on input size, nesting depth, disclosures, CBOR items, certificates and embedded credentials; no recursion without a depth bound |
| Server-side request forgery, tracking by the issuer | No network access exists in the core. URLs are reported, not dereferenced |
| Weak keys | RSA below 2048 bits refused; private JWKs refused as known keys |
| Clock manipulation | The host supplies the time explicitly; skew tolerance capped at one hour; `verifiedAt` recorded in the report |
| Leaking personal data through diagnostics | Check `detail` strings and errors never contain claim values, and the raw credential is never copied into a report. Tested for `inspect` and for `verify` (reports and both CLI output streams): no segment of the credential, the trust pack or the status list, no digest of an undisclosed claim, no holder or registered public key, no nonce or audience, no status list URL; claim values only in `claims` and `attributes`. A report does name, by design: the issuer identifier the credential states (a `did:key` or `did:jwk` identifier is itself a public key), the key identifier and certificate subject, the registered display name, and the trust pack id, version and registration id; an unregistered status value is given as a number |
| Memory unsafety | `#![forbid(unsafe_code)]` in the core, facade and CLI. Unsafe code exists only in dependencies (notably `ring`) and in generated FFI glue |
| Supply chain | Small, pinned (`Cargo.lock`) dependency set; automated gate against credential libraries, network stacks and runtimes; license allow list |

## Privacy

- vchecklib stores nothing and sends nothing.
- Undisclosed SD-JWT claims and unpresented mdoc elements are not listed, and
  their count is not reported.
- A report contains the disclosed claim values. Logging or persisting a
  report is processing personal data; the host decides and is responsible.
- The CLI truncates long values and shows binary values only by length.

## What `verify` adds, and what it still does not prove

`verify` answers one question: does this credential satisfy this policy,
according to the issuers in my trust store? `accepted` means every check the
policy requires is `passed`. Anything that could not be established makes the
verdict `incomplete`; a network failure, a missing status list or an
unregistered issuer can never produce `accepted`.

| `accepted` establishes | It does not establish |
|---|---|
| The issuer signature verifies with key material your trust store registers, for this credential type | That the trust pack itself is right: you chose its signer |
| A status list signed by that issuer, fresh enough for the policy, does not revoke or suspend the credential (when the credential references one) | That an issuer who publishes no status has not withdrawn the credential |
| The verified, disclosed claims state an accepted student status that has not ended | That the claims are true: the issuer vouches for them |
| The holder proof is bound to your session (unless you allowed static credentials) | That each nonce is used once: remembering nonces is your job |
| `student.person`: you told vchecklib a person compared name or portrait | That the comparison happened or was right |

Things to get right as the caller:

- **Pack signer keys** come from a channel you trust, never from next to the
  pack. Persist the pack `version` and pass it back as the minimum, or an
  older pack can be replayed.
- **Status URLs come from the credential.** Your `ResourceResolver` should
  fetch `https` only, refuse redirects to other schemes and to private
  addresses, and bound response size and time. Report the real fetch time:
  it is what freshness is judged by. Requesting a list tells its host that
  some credential on it is being checked.
- **`allow_static_credential`** means anyone holding a copy can present the
  credential. Show that the presenter was not verified.
- **A Bitstring list is not tied to its URL** by a signed field in this
  release. Fetch it from the URL the report names, over TLS.

## Assumptions

- The `CryptoProvider` is correct. The default one is `ring`.
- The host supplies an honest time when it matters.
- Keys given as `KnownKey`, pack signer keys and local trust data are ones
  the caller really trusts.
- Resources handed to `verify` were fetched from the URL they are labelled
  with, at the time stated.

## Known limitations of this release

- X.509 path validation is limited to signatures, validity, name chaining,
  `basicConstraints`, `keyUsage` and path length. No revocation, name
  constraints, policy processing or IACA profile checks. Without a trust
  anchor an embedded certificate proves nothing about identity.
- Status is evaluated by `verify` only, from lists the host fetches. No
  certificate revocation. The certificate an mdoc may name in its status
  reference is ignored: a list counts only when signed by a key or under a
  certificate registered for the issuer. `extKeyUsage` of a signing
  certificate is not evaluated.
- A status list is attributed by its signature, not by the issuer it
  names: the specification lets another party issue the list, and a real
  issuer was seen to sign lists under a name other than the one in its
  credentials. Whoever holds a certificate under a certificate registered
  for an issuer can therefore sign that issuer's status lists. When a root
  is shared by several issuers, register the issuing CA or the signer
  certificate of each, not the root.
- `verify` takes one credential; W3C presentations are not verified against
  a policy.
- OpenID4VP: replay protection depends on the host storing the used
  transaction. The response is not bound to the user's browser or device
  session. An unsigned request is not authenticated to the wallet. See
  [OpenID4VP](../reference/openid4vp.md#what-this-does-not-prove).
- OpenID4VP private keys. The SDK is no longer free of them (D-27):
  - A stored transaction holds the private key its response is encrypted
    to. **Treat stored transactions as secrets**: access-controlled storage,
    no logging, deletion on expiry. Once a response was evaluated the
    private key is gone from the transaction. A leaked unused transaction lets the
    reader decrypt one response if they also capture it; it does not let
    them forge a presentation, and it says nothing about other requests.
  - The request signing key is held in memory by the `Verifier` for as long
    as it lives, in a plain buffer that is not wiped. Whoever obtains it can
    issue requests in your name. The SDK does not store it.
  - Both are redacted from `Debug` output and absent from reports, request
    parameters and request objects (tested). The ECDH step uses the `p256`
    crate; decryption failures are reported with one reason code and no
    detail that depends on the plaintext.
  - Undecryptable input does not use up a transaction, so posting garbage to
    a response URI cannot cancel a pending request. It still costs one ECDH
    and one AES-GCM attempt per request: rate-limit the endpoint.
- Nonce, audience and session binding are checked only when the caller
  supplies the expected values. Without them a presentation can be replayed
  against `inspect`, and `presentation_binding` says `unknown`.
- mdoc MAC device authentication is not verified (it needs the reader's
  session key); device-signed data elements are not reported as claims.
- No fuzzing campaign and no independent security review have been done yet.
  Both are prerequisites for a 1.0 release.
- Signature verification time is not hardened against timing analysis beyond
  what `ring` provides. Verification uses public data only.

## Reporting

See [SECURITY.md](../../SECURITY.md).
