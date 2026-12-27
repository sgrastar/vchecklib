# OpenID4VP: requesting a presentation and verifying the response

vchecklib implements the verifier side of
[OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)
with DCQL, without doing any I/O. Your application shows the request,
receives the POST, and stores one small object in between. With a request
signing key it produces the kind of request the
[High Assurance Interoperability Profile](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)
(HAIP) asks of a verifier: signed, identified by its certificate, answered
with an encrypted response.

```
start_presentation(policy)  ->  Transaction  ->  request URL  ->  wallet
                                    |                                |
                               (you store it)        GET request_uri (signed requests)
                                    |                                |
                               request_object(transaction)  <--------+
                                    |
wallet  ->  POST to response_uri  ->  verify_response(transaction, body)  ->  ResponseReport
                                    |
                               (you store it again: it is used up)
```

## What is implemented

| | |
|---|---|
| Response mode | `direct_post.jwt` (encrypted, the default) and `direct_post` |
| Response encryption | JWE compact, `ECDH-ES` on P-256, `A128GCM` or `A256GCM`; a key pair per request |
| Query language | DCQL: `credentials`, `credential_sets`, `claims`, `claim_sets`, `values`, `multiple`, `require_cryptographic_holder_binding`, `trusted_authorities` of type `aki` |
| Credential formats in a response | `dc+sd-jwt` (Key Binding JWT), `mso_mdoc` (DeviceAuth over the OpenID4VP handover) |
| Request | Signed request object (JAR, `ES256`, `x5c`) fetched from `request_uri` with GET or POST (`wallet_nonce`); or every parameter in the URL, unsigned |
| Client Identifier | `x509_hash:` (computed from the certificate), `x509_san_dns:`, `redirect_uri:`, or a string of your own |

Not implemented, and why:

- **W3C formats in a response** (`jwt_vc_json`, `ldp_vc`). A presentation of
  one is reported as `DCQL_FORMAT_UNSUPPORTED` and the verdict is
  `unsupported`.
- **`trusted_authorities` of the types `etsi_tl` and `openid_federation`.**
  Kept in a query you supply and sent, never evaluated; the report says so.
  The type `aki` is implemented (see below).
- **The redirect after the response** (`redirect_uri` in the HTTP answer to
  the wallet's POST, for same-device flows). Your response endpoint returns
  it; the SDK does not make response codes.
- **Request signing keys other than ECDSA P-256**, keys in an HSM or a
  cloud KMS, and the `decentralized_identifier`, `verifier_attestation` and
  `openid_federation` prefixes.
- **`wallet_metadata`.** The wallet's POST to the request URI may say which
  keys and algorithms it supports. It is not read: the request is the same
  for every wallet.
- **The Digital Credentials API**, `transaction_data`, verifier attestations.

## The two keys

| Key | Who makes it | Where it lives | Used for |
|---|---|---|---|
| Response encryption key (P-256) | The SDK, one per request | In the transaction you store | The wallet encrypts its response to the public half; `verify_response` decrypts with the private half |
| Request signing key (ECDSA P-256) and its certificate | You, once; a CA you and the wallets trust issues the certificate | Wherever you keep secrets; handed to the verifier when it is built | Signing request objects |

The encryption key needs nothing from you. It is made when the request
starts and stored with the transaction. When a response is evaluated, the
private half is dropped from the transaction, so what you store afterwards
can no longer decrypt anything. This is a deliberate exception to "a
verifier holds no private keys" ([D-27](../design/decisions.md)): it is why
**a stored transaction is a secret until it is used**. Whoever reads it
before the response arrives can decrypt that one response. Do not log it,
overwrite it (do not keep the old copy) when you store the used transaction,
and delete transactions that expired without an answer.

The signing key is long-lived and identifies you. Give it as PKCS#8 PEM with
the certificate chain as PEM, leaf first, without the root. When the
verifier is built, the SDK checks that the key signs, that it belongs to the
leaf certificate, and that the leaf is not issued to itself (subject equal
to issuer, which every self-signed certificate is; wallets refuse those).
With an `x509_san_dns` identifier the name must be a `dNSName` of the leaf.
It does not check the certificate's validity period, its profile, or
whether any wallet trusts the CA. Signing needs the `x509` feature (part of
the default build); without it a signer is refused.

## Starting a request

You choose the response URI, and with a signer the request URI. The SDK
chooses the rest: the Client Identifier, the encryption key, 24 random bytes
each for `nonce` and `state`, a lifetime of five minutes, and the DCQL query.

| | With a request signer | Without |
|---|---|---|
| Client Identifier | `x509_hash:` + base64url SHA-256 of the leaf certificate | `redirect_uri:` + the response URI |
| Request | signed object, fetched from the request URI you name | every parameter in the URL |
| Response | encrypted | encrypted |
| Accepted by HAIP wallets | meant to be (not yet tested against one) | no |

Each default can be overridden: your own Client Identifier, no encryption
(`encrypt_response: false`), POST to the request URI, a query that does not
name certificate authorities (`trusted_authorities: false`). Combinations that
cannot work are refused when the request is started: a request URI without a
signer, a signed prefix without a request URI, an `x509_hash` identifier
that is not the signer's certificate, an `x509_san_dns` name that is not the
host of the response URI or not a DNS name of the signer's certificate, a `redirect_uri` identifier that differs from the
response URI.

 If you supply `nonce` or `state` yourself, they
must be fresh, cryptographically random values of at least 128 bits; the SDK
can only check their length (22 characters or more). A `state` is required
when the query asks for a presentation without a holder proof.

The default query asks for exactly what the policy needs, from the issuers
your trust packs register for SD-JWT VC or mdoc:

| Policy | Requested claims |
|---|---|
| `student.eligibility`, `student.institution` | the claim behind `studentEligibility`; the claim behind `validUntil` where the profile has one |
| `student.person` | the same, and the claim behind `fullName` or `portrait` |

Alternatives are expressed with `claim_sets` and `credential_sets` (any one
of the registered kinds of credential). The order of `claim_sets` is the
verifier's preference, and a wallet returns the first alternative it can
satisfy, so the smallest comes first: the validity date is only an
alternative, because the policy accepts the credential's own expiry as the
end of validity. Nothing else is requested: the student number, for example,
is never asked for. A wallet that discloses more than was asked is not
rejected for it; the report lists what came.

### Naming the issuers' authorities

Where it can, the default query also tells the wallet which issuers you
accept, so that it does not offer (and disclose) a credential you would
refuse: `trusted_authorities` with one entry of type `aki`, whose values
are authority key identifiers, base64url (6.1.1). HAIP obliges wallets to
understand this type.

```json
"trusted_authorities": [{ "type": "aki", "values": ["rEzZSS79catzFuWXBL3wcSRoDTM"] }]
```

The values come from the certificates your trust packs register:

| Registered certificate | Value written |
|---|---|
| A CA (root or intermediate) | its subject key identifier, which the certificates it issues name as their authority |
| A pinned signer certificate (not a CA) | the authority key identifier it names itself |

This is written for a kind of credential only when **every** issuer you
trust for it can be named that way: registered by certificates alone (no
`keys`, no DID), each certificate stating the identifier. Otherwise it is
left out for that credential query, because the query must never rule out
an issuer the trust pack accepts.

**One assumption remains, and it is yours to check.** For a registered CA
the SDK writes the CA's key identifier and relies on the certificates that
CA issues naming it in an authorityKeyIdentifier, as RFC 5280 (4.2.1.1)
requires of a CA. Chain validation itself does not need the extension, so
`verify` accepts a credential whose signer certificate lacks it; a request
that names the authority does not: a wallet will not offer that credential,
and a response that carries it anyway is rejected with
`DCQL_TRUSTED_AUTHORITY_NOT_MATCHED`. If an issuer of yours signs with such
certificates, turn the member off with `trusted_authorities: false` (CLI
`--no-trusted-authorities`), which is also the switch for a wallet that
cannot handle it. A pinned signer certificate carries no such assumption:
its own extension is read.

A query of your own is checked when the request is made. Two limits apply to
SD-JWT VC claims: a path starts with a claim name, and the claims the
verifier evaluates itself (`iss`, `exp`, `vct`, `cnf`, `status` and the like)
cannot be requested, because reports do not list them as claims. `student.institution` asks only for credentials
of the named issuer registration. You can supply your own query instead.

The request parameters:

```json
{
  "response_type": "vp_token",
  "response_mode": "direct_post.jwt",
  "client_id": "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk",
  "response_uri": "https://verifier.example/response",
  "nonce": "…", "state": "…",
  "dcql_query": { "credentials": [ … ] },
  "client_metadata": {
    "vp_formats_supported": { "dc+sd-jwt": { … }, "mso_mdoc": { … } },
    "jwks": { "keys": [ { "kty": "EC", "crv": "P-256", "x": "…", "y": "…", "use": "enc", "alg": "ECDH-ES", "kid": "…" } ] },
    "encrypted_response_enc_values_supported": ["A128GCM", "A256GCM"]
  }
}
```

`sd-jwt_alg_values` and the other algorithm lists name what this build
verifies, with fully specified identifiers (`Ed25519`, not `EdDSA`).

`kid` is the RFC 7638 thumbprint of the key. Both content encryption
algorithms are listed because HAIP requires verifiers to support both; the
wallet picks one.

`request_url(endpoint)` gives the URL to show the wallet (`openid4vp://`,
`haip-vp://`, or a wallet's HTTPS endpoint):

- With a request URI: `client_id` and `request_uri` only. Short enough for a
  QR code.
- If you allowed POST: also `request_uri_method=post` and `client_metadata`
  without `jwks`, that is `vp_formats_supported` and, when the response is
  to be encrypted, `encrypted_response_enc_values_supported`. OpenID4VP 5.1
  recommends this so that the wallet can limit the `wallet_metadata` it
  posts. The URL grows from about 160 to about 640 characters with both
  formats and encryption, which still fits a QR code but makes a denser
  one. It is an unsigned hint: the wallet acts on the request object, which
  is where the response encryption key is. A client identifier without the
  `x509_hash:` or `x509_san_dns:` prefix is taken to be registered with the
  wallet (5.9.2) and gets no `client_metadata` in the URL. The request
  object still carries it for such a client, which a wallet may refuse
  (8.5): pre-registered clients are not otherwise supported.
- Without: every parameter, unsigned.

### The request object

Serve `request_object(transaction)` at the request URI, with the content
type `application/oauth-authz-req+jwt`. It is a JWS:

| | |
|---|---|
| Header | `alg` `ES256`, `typ` `oauth-authz-req+jwt`, `x5c` (your chain, leaf first) |
| Claims | the request parameters above, `aud` `https://self-issued.me/v2`, `iat`, `exp` (the deadline of the transaction) |
| `wallet_nonce` | present when the wallet fetched the request with POST and sent one: pass the POST body to `request_object` |

The object is made on demand from the stored transaction and can be made
again; nothing about it is stored. `Verifier::request_object` refuses a
transaction that is used or whose deadline has come (the core function
`Transaction::request_object` has no clock and checks only "used"). Your
endpoint only has to find the transaction and return the string, with no
line break after it. Give each transaction its own request URI, with an
identifier that cannot be guessed (RFC 9101, 5.2.1): whoever fetches the
object learns the nonce.

## The transaction

A transaction is the verifier's memory of one request. Its JSON form
(`version` 1) is what you store:

| Member | |
|---|---|
| `clientId`, `responseUri`, `nonce`, `state` | the values of the request |
| `dcqlQuery` | the query that was sent |
| `createdAt`, `expiresAt` | Unix seconds |
| `used` | whether a response was already evaluated |
| `requestUri`, `requestUriMethod` | only for a signed request |
| `responseEncryptionKey` | only for an encrypted response: `kid`, `d` (the private key), `x`, `y` |

Rules:

- Keep it on the verifier's side and treat it as a secret. It holds the
  nonce and the private key of the response.
- **Give every transaction its own response URI** (`…/response/{id}`). An
  encrypted response has to be matched to its transaction before it can be
  decrypted, and `state` may be inside the encryption. If you must share
  one response URI, look the transaction up by the `kid` in the JWE header:
  it equals `Transaction::response_key_id`. Wallets are required to send it
  (8.3); a response without one is still decrypted if you found the
  transaction some other way.
- **Store it again after `verify_response`, before you act on the verdict.**
  The call marks it as used; a second response to a used transaction is
  `TRANSACTION_ALREADY_USED`. This is how a replayed response is rejected,
  and it only works if the used state is persisted.
- "Load, verify, store" must be atomic per transaction, also between two
  processes on one machine: a row lock, a compare-and-set on `used`.
  vchecklib cannot do that for you. The CLI shows one way: it holds an
  exclusive lock on the transaction file from reading it until the used
  state is written (to a temporary file that replaces the old one), and
  prints nothing if that fails.
- A response whose `state` differs does not use the transaction up: it
  belongs to something else.

## Verifying a response

Input: the body of the POST (form-encoded), or the same parameters as a JSON
object. `vp_token` is a JSON object from credential query id to an array of
presentations. An encrypted response has one parameter, `response`: a JWE
whose plaintext is a JSON object with those parameters.

Checked in this order; the first problem ends the evaluation:

1. Size and syntax of the response. An encrypted response is decrypted:
   `alg` must be `ECDH-ES`, `enc` one of the two offered, `epk` a point on
   P-256, `kid` (if present) the key of this transaction; no compression, no
   `crit`. Anything else, or a wrong authentication tag, is
   `RESPONSE_DECRYPTION_FAILED`. **The transaction is not used up**: what
   cannot be decrypted may come from anyone.
2. `state` equals the transaction's. It may be inside the JWE, beside it as
   a form parameter, or both; if both, they must be equal.
3. The transaction is unused, and is now marked as used.
4. The response arrived before `expiresAt` (plus clock skew).
5. The wallet did not answer with `error`.
   An error is also accepted unencrypted (8.3.1), since a wallet that cannot
   encrypt has no other way to say so.
   If the request asked for encryption and the response has presentations
   in the clear, it is `RESPONSE_NOT_ENCRYPTED`, however valid they are.
6. Every key of `vp_token` is a credential query of the request; each has at
   least one presentation, and one at most unless the query says `multiple`.

Then every presentation is verified with `verify` under your policy, with
the session values taken from the transaction:

| Format | Bound to the transaction by |
|---|---|
| `dc+sd-jwt` | Key Binding JWT: `nonce` equals the nonce, `aud` equals the whole Client Identifier including its prefix, `iat` is not older than the request (within the clock skew, 60 seconds by default) |
| `mso_mdoc` | DeviceAuth over `SessionTranscript = [null, null, ["OpenID4VPHandover", SHA-256(CBOR([client_id, nonce, jwk_thumbprint, response_uri]))]]` (Appendix B.2.6.1). `jwk_thumbprint` is the SHA-256 thumbprint of the response encryption key as a byte string, or `null` when the response is not encrypted |

An mdoc presentation must be what B.2.5 says: a `DeviceResponse` with
status 0, in base64url without padding. A bare document, hex or standard
base64, which `verify` reads from a file, are rejected here.

Each presentation is then compared with its credential query:

- the format, and `vct_values` or `doctype_value`;
- the requested claims (all of them, or one whole `claim_sets`
  alternative), including `values`. Paths are followed element by element
  (7.1.1): `["a", "b"]` is the member `b` of the claim `a`, never a claim
  named `a.b`, and a path that meets a value of the wrong type selects
  nothing;
- the holder proof. Unless the query says
  `require_cryptographic_holder_binding: false`, a holder proof bound to
  this request must have been verified, **whatever the policy would settle
  for**. A presentation without any proof is then
  `DCQL_HOLDER_BINDING_NOT_VERIFIED` with state `failed`, and the response is
  rejected even under a policy that allows static credentials. When a proof
  is there but could not be verified (an issuer that is not trusted, for
  example), the state is `unknown` and the verdict of the credential
  decides. A static credential is accepted only when both the query and the
  policy allow it;
- `trusted_authorities`, when the query has it. The credential matches when
  it matches one entry. For `aki`: a certificate on the issuer's chain names
  one of the key identifiers as its authority. Only the certificates of the
  path that was **validated up to one of your trust anchors** count, leaf
  first, up to and without the anchor (or including it when the anchor is a
  pinned certificate of the chain itself): an `x5chain` of an mdoc is not
  covered by the issuer signature, and a certificate nobody validated says
  nothing. The chain counts also when a key you registered verified the
  signature, as long as it is the key of the chain's leaf.

  | Situation | `query` |
  |---|---|
  | A named key identifier is on the validated path | `DCQL_MATCH` |
  | Issuer signature verified, no named identifier on a validated path (another authority, a certificate without the extension, a credential verified by a registered key or DID alone) | `DCQL_TRUSTED_AUTHORITY_NOT_MATCHED`, `failed`: the response is rejected |
  | The issuer signature was not verified, so no path was validated | `DCQL_TRUSTED_AUTHORITY_NOT_MATCHED`, `unknown`: the verdict of the credential decides |
  | No `aki` entry matches and the query also has an entry of a type that is not evaluated | `DCQL_MATCH`, with `detail` naming the type |

  An entry of another type never decides, in either direction: whether the
  issuer is trusted was settled by the trust pack before the query is
  looked at. A build without the `x509` feature reports `unknown`.

## The response report

```json
{
  "schemaVersion": 1,
  "kind": "openid4vp_response",
  "verdict": "accepted",
  "code": "RESPONSE_SATISFIES_REQUEST",
  "detail": "every presented credential was accepted",
  "policyId": "student.eligibility",
  "policyVersion": 1,
  "credentials": [
    {
      "queryId": "student_0",
      "index": 0,
      "query": { "state": "passed", "code": "DCQL_MATCH", "detail": null },
      "report": { "…": "a verify report, see report-schema.md" }
    }
  ],
  "verifiedAt": "2026-12-26T00:00:00Z",
  "coreVersion": "0.1.0"
}
```

The verdict:

| Verdict | When |
|---|---|
| `rejected` | The response is not acceptable as a whole (steps 1 to 6), a presented credential was rejected or does not match its query, or a credential the request requires is missing |
| `accepted` | Every presented credential was accepted by the policy and matches its query, and the request is answered in full |
| `unsupported` | Nothing failed, but a presented credential is of a format or algorithm that is not supported |
| `incomplete` | Nothing failed, but a presented credential is `incomplete`: untrusted issuer, missing status list, no holder proof, human check not confirmed |

One bad presentation rejects the whole response, even when another
presentation would satisfy the request.

The report holds no nonce, no state and no raw presentation. Reason codes
are listed in [reason-codes.md](reason-codes.md#openid4vp-response).

Status lists work as for `verify`: `response_required_resources` names the
URLs without using the transaction up; fetch them, then verify once.

## What this does not prove

- That the wallet is one you would trust, or that the user saw what was
  requested.
- That the response reached you over the connection the QR code was shown
  on. An attacker who relays your request to a victim gets a valid response
  for your nonce; binding the response to the browser or device session is
  the application's task (a same-device flow, or the redirect with a
  response code that the response endpoint may return, section 8.2 of the
  specification).
- That the request was not altered on the way, when it is unsigned. Such
  requests are bound to the response only through `client_id`, `nonce` and,
  for mdoc, `response_uri` and the encryption key.
- That nobody else read the response. Encryption protects it between the
  wallet and whoever holds the stored transaction; see "The two keys".
- That your certificate is one wallets accept. The SDK signs with what you
  give it.

## Interoperability

Verified against fixtures built independently of the SDK (see
`test-vectors/tools/openid4vp_fixtures.py`; the encrypted responses are made
by `jwe.py`, an AES-GCM and Concat KDF written for the purpose, with
`openssl` doing the key agreement) and against a wallet written with `ring`
(`crates/vchecklib/tests/support/wallet.rs`, used by `openid4vp_haip.rs` and
`relay_server.rs`).

**One independent wallet so far.** Seven responses (six presentations and one denial) from the EUDI Dev
Wallet v3.15.1, an unofficial development wallet running in a debug mode,
are recorded in [test-vectors/interop](../../test-vectors/interop/README.md)
and replayed by the tests: signed requests (`x509_hash:`) fetched with GET
and with POST, encrypted and unencrypted responses, a revoked credential, a
denied request, an issuer whose certificate is not registered, and an mdoc. The SD-JWT VC cases end
as the [test procedure](../guides/wallet-testing.md) expects. The mdoc PID
passes every cryptographic check, including the session transcript, and ends
as `incomplete`: it carries a status reference, and a status reference in an
mdoc is not evaluated. That wallet did not enforce trust in the verifier's
certificate; no wallet that does has been tested, and no conformance suite.

Known open points for HAIP:

- `trusted_authorities` (`aki`) is written and checked, and one wallet has
  answered a query that carries it. Certificates without a subject or authority key
  identifier cannot be named; a trust pack with such an issuer gets no
  `trusted_authorities` for the credentials concerned.
- Whether wallets expect `state` inside or beside the JWE is not specified;
  both are accepted. The one wallet tested puts it inside.
- A wallet may read `Ed25519` in the metadata differently from a credential
  whose header says `EdDSA` (the SDK verifies both).
- The certificate profile wallets require of a verifier (the ecosystem's
  trust list, extended key usage) is outside the SDK.
