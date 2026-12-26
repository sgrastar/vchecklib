# CLI quickstart

```console
$ cargo install --path crates/vchecklib-cli     # installs the `vchecklib` binary
```

## inspect

```console
$ vchecklib inspect <FILE | ->  [--json] [--key FILE]... [--format NAME] [--now TIME] [--offline]
```

| Option | Meaning |
|---|---|
| `-` | read the credential from standard input |
| `--json` | print the report as JSON ([schema](../reference/report-schema.md)) |
| `--trust-root FILE` | a certificate (DER or PEM) you trust as the root of an embedded `x5c` / `x5chain`, or as the signer itself; repeatable |
| `--nonce TEXT`, `--audience TEXT` | for a presentation you requested: the nonce you sent and your identifier as the holder addressed it. Both are needed for `presentation_binding` to pass |
| `--max-age SECS` | fail holder proofs older than this. Alone it bounds the age and establishes no binding |
| `--session-transcript FILE` | CBOR `SessionTranscript` of an mdoc session; enables verification of the device signature |
| `--require-signature` | exit with 2 unless the issuer signature was verified with a key from `--key` or `--trust-root` |
| `--key FILE` | a public JWK or JWK Set you vouch for; repeatable. Applies to every issuer: pass only the keys of the issuer you expect |
| `--format NAME` | skip detection: `sd-jwt`, `jwt`, `w3c-json`, `mdoc` (binary, base64url or hex) |
| `--now TIME` | verify as of an RFC 3339 time or Unix seconds |
| `--offline` | accepted for clarity; `inspect` never uses the network |

```console
$ vchecklib inspect test-vectors/fixtures/student-id.sdjwt --key test-vectors/keys/issuer-jwks.json
$ vchecklib inspect test-vectors/fixtures/student-id-device-response.cbor --json | jq '.checks'
$ pbpaste | vchecklib inspect -
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | inspected: nothing failed. **Not** acceptance: read the checks |
| 1 | rejected: the input is malformed, or a check failed (bad signature, tampered data, expired, invalid holder proof, wrong nonce, invalid certificate chain) |
| 2 | with `--require-signature`: nothing failed, but an issuer signature was not verified with a key from `--key` or `--trust-root` |
| 3 | unsupported format, revision or algorithm |
| 4 | usage or I/O error |

Exit code 0 does not mean the signature was verified: without a key for the
issuer the check is `unknown`, which is not a failure. To require a verified
signature in a script, add `--require-signature`:

```console
$ vchecklib inspect vc.sdjwt --key jwks.json --require-signature && echo "signed by a key I trust"
```

It demands that the issuer signature — of every credential, for a
presentation — verified with a key you vouch for: one from `--key`, or a
certificate that chains to `--trust-root`. A key the credential brings along
(an unanchored certificate, a `did:key`) is not enough, because anyone can
attach one. A presentation must contain at least one credential. Exit codes
1 and 3 keep their meaning: the switch only turns a 0 into a 2. The report
itself does not change. For other conditions, assert
on the JSON:

```console
$ vchecklib inspect vc.jwt --json --key jwks.json \
    | jq -e '.checks[] | select(.id == "issuer_signature") | .state == "passed"'
```

## formats

```console
$ vchecklib formats
```

Lists the format families compiled into the binary.

## verify

```console
$ vchecklib verify <FILE | -> --policy ID --trust-pack FILE --pack-key FILE [OPTIONS]
```

Decides whether a credential satisfies a policy, trusting only the issuers
in the [trust pack](../reference/trust-pack.md).

| Option | Meaning |
|---|---|
| `--policy ID` | `student.eligibility`, `student.institution` or `student.person` |
| `--trust-pack FILE` | signed trust pack; repeatable |
| `--pack-key FILE` | public JWK or JWK Set of the pack signer; repeatable. Every key is accepted for every pack |
| `--min-pack-version N` | refuse a pack older than version N. Only with a single `--trust-pack`; the SDKs take a minimum version per pack |
| `--local-trust FILE` | unsigned trust data you registered yourself; repeatable |
| `--institution ID` | with `student.institution`: the issuer id in the pack |
| `--allow-static` | accept a credential without a holder proof bound to this session |
| `--resource URL=FILE` | a status list you fetched from URL; repeatable |
| `--resource-age SECS` | how long ago the `--resource` files that follow this option were fetched (default 0) |
| `--status-max-age SECS` | accept status lists fetched at most this long ago (default 86400) |
| `--human-check-confirmed` | with `student.person`: a person compared name or portrait with the presenter |

`--json`, `--format`, `--now`, `--nonce`, `--audience`, `--max-age` and
`--session-transcript` work as for `inspect`. `--key`, `--trust-root` and
`--require-signature` are not accepted: `verify` trusts only the trust pack.

Exit codes: 0 `accepted`, 1 `rejected`, 2 `incomplete` (nothing failed, but
something the policy requires could not be established), 3 `unsupported`,
4 usage or I/O error, including a trust pack that does not load.

```console
$ cd test-vectors
$ vchecklib verify verify/student.sdjwt --policy student.eligibility \
    --trust-pack trust/students.pack.jwt --pack-key keys/pack-signer-jwk.json \
    --nonce n-0S6_WzA2Mj --audience https://verifier.example.org --now 2026-12-26T00:00:00Z
ACCEPTED - every check the policy requires passed
policy      student.eligibility (version 1)
...
```

The CLI never fetches. For a credential that references a status list it
prints what it needs, and the exit code is 2 until you supply it:

```console
$ vchecklib verify verify/status-valid.sdjwt ...
INCOMPLETE - nothing failed, but the policy is not satisfied; see the checks marked ?
...
needs       --resource https://issuer.example.edu/statuslists/1=<FILE>
$ curl -sS -o list.jwt https://issuer.example.edu/statuslists/1
$ vchecklib verify verify/status-valid.sdjwt ... --resource https://issuer.example.edu/statuslists/1=list.jwt
```

## request and response

Ask a wallet for a student credential with
[OpenID4VP](../reference/openid4vp.md), then verify what it posted:

```sh
vchecklib request --policy student.eligibility \
    --trust-pack students.pack.jwt --pack-key pack-signer.jwk.json \
    --signing-key verifier-key.pem --certificate verifier-chain.pem \
    --request-uri https://verifier.example/request/6fH2xQ9bT0aLw3ZkVn5E --request-object request.jwt \
    --response-uri https://verifier.example/response/6fH2xQ9bT0aLw3ZkVn5E \
    --transaction tx.json
# transaction tx.json (answer by 2026-12-26T00:05:00Z)
#             holds the key that decrypts the response: keep it private
# request     openid4vp://?client_id=x509_hash%3A...&request_uri=https%3A%2F%2F...
# object      request.jwt: serve it at https://verifier.example/request/6fH2xQ9bT0aLw3ZkVn5E as application/oauth-authz-req+jwt

vchecklib response body.txt --transaction tx.json --policy student.eligibility \
    --trust-pack students.pack.jwt --pack-key pack-signer.jwk.json
# ACCEPTED - the response answers the request and satisfies the policy
```

`request` writes the transaction (nonce, state, query, and the private key
the response will be encrypted to) to a new file that only you can read, and
prints the request URL; turn it into a QR code with any tool. It never
overwrites a transaction file. With a signing key it also signs the request
object, which you serve at the request URI.

Without `--signing-key`, leave `--request-uri` out: the request is then
unsigned and whole in the URL (`redirect_uri:` client identifier). Wallets
that follow HAIP refuse that; it is for testing and for wallets you control.

`response` takes the POST body (form-encoded, or the same parameters as
JSON) and the transaction file, and decrypts an encrypted response with the
key in it. It marks the transaction as used before it
prints the result, so running it again with the same body exits with 1 and
`TRANSACTION_ALREADY_USED`. The file is locked while this happens: of
several `response` commands started together for one transaction, one is
evaluated and the others are replays. The lock is a file next to the
transaction (`tx.json.lock`), which stays there. A response that does not
belong to the transaction (another `state`, or one that cannot be
decrypted) leaves the transaction file untouched.

| Option (`request`) | |
|---|---|
| `--transaction FILE` | where to write the transaction; must not exist |
| `--response-uri URL` | the HTTPS URL the wallet posts to |
| `--signing-key FILE`, `--certificate FILE` | sign the request: a PKCS#8 ECDSA P-256 key (PEM) and its certificate chain (PEM, leaf first, without the root) |
| `--request-uri URL` | where you will serve the request object; required with a signing key |
| `--request-object FILE` | write the signed request object here instead of printing it |
| `--client-id ID` | default: `x509_hash:` and the certificate hash, or without a signing key `redirect_uri:` and the response URI |
| `--no-encryption` | ask for a `direct_post` response in the clear |
| `--no-trusted-authorities` | leave `trusted_authorities` out of the default query (it names the certificate authorities of issuers the trust pack registers by certificate alone) |
| `--dcql FILE` | your own DCQL query; default: what the policy needs |
| `--nonce TEXT`, `--state TEXT` | default: 24 random bytes each |
| `--lifetime SECS` | time to answer (default 300) |
| `--endpoint URL` | start of the request URL (default `openid4vp://`) |

`response` accepts the policy, trust, `--resource` and
`--human-check-confirmed` options of `verify`; use the policy of the
request. Nonce, audience and SessionTranscript come from the transaction and
cannot be given on the command line. Exit codes are those of `verify`;
`request` exits with 0 or 4.

## Not in this release

`profiles` and `trust` management commands. The CLI does not listen for the
wallet's POST: `response` verifies a body you received.

## Checking a presentation you requested

```console
$ vchecklib inspect test-vectors/fixtures/student-id-kb.sdjwt \
    --key test-vectors/keys/issuer-jwks.json \
    --nonce n-0S6_WzA2Mj --audience https://verifier.example.org
$ vchecklib inspect test-vectors/fixtures/student-id-device-auth.cbor \
    --trust-root test-vectors/keys/issuer-es256-cert.der \
    --session-transcript test-vectors/fixtures/session-transcript.cbor
```

The first reports `presentation_binding: passed / PRESENTATION_BINDING_VALID`;
with another nonce it is `failed / NONCE_MISMATCH` and the exit code is 1.
The second verifies the mdoc device signature over the session transcript and
reports the signer certificate as `trusted_certificate`.
