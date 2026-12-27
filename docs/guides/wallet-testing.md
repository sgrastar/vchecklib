# Testing against a real wallet

vchecklib's OpenID4VP code is verified against fixtures and a wallet written
for its tests, and against one wallet somebody else wrote (the runs in
[test-vectors/interop](../../test-vectors/interop/README.md)). This guide is
how to test another: run the relay example, point a wallet
at it, and record what happened.

The relay (`crates/vchecklib/examples/relay_server`) is the smallest backend
a verifier needs. It is also the integration example for
[OpenID4VP](../reference/openid4vp.md): `app.rs` is the three calls
(`start_presentation`, `request_object`, `verify_response_blocking`) and
what must be stored between them.

```
browser ── POST /start ─────────────▶ relay: start_presentation, keep the transaction
browser ◀─ /session/{page} ────────── the request link (and QR code), refreshed until answered
wallet ─── GET /request/{id} ───────▶ relay: request_object           (signed requests only)
wallet ─── POST /response/{id} ─────▶ relay: verify_response_blocking, keep the report
browser ◀─ /session/{page} ────────── verdict and report
```

**Use test credentials only.** The relay is a test tool: sessions live in
memory, anyone who reaches it can start a request, and the tunnel in front
of it is run by a third party. Do not present a credential of a real person
to it.

## What you need

| | |
|---|---|
| A wallet holding a test credential | SD-JWT VC (`dc+sd-jwt`) or mdoc (`mso_mdoc`), with a holder key |
| The issuer's key material | Its certificate (CA or signer) or public JWK, to register as trusted |
| A public HTTPS address for your machine | A tunnel such as `cloudflared` or `ngrok`, or a host with a reverse proxy |
| For signed requests (HAIP wallets) | A key and certificate for the verifier that the wallet accepts |
| Optional | `qrencode`, to show the request as a QR code on the session page; `curl`, for `--fetch-status` |

## 1. Check the relay without a wallet

```console
$ cargo test -p vchecklib --all-features --test relay_server
```

This drives the relay with the test wallet: start, fetch the request object,
post an encrypted response, read the result, replay. If it fails, nothing
below will work.

## 2. Get a public HTTPS address

Wallets post only to HTTPS. The relay speaks plain HTTP on
`127.0.0.1:8080`; put TLS in front of it. With a tunnel:

```console
$ cloudflared tunnel --url http://127.0.0.1:8080
```

or

```console
$ ngrok http 8080
```

Either prints an address such as `https://random-words.trycloudflare.com`.
That origin is `--public-url` below. With a free tunnel it changes on every
start, and so does everything derived from it: the request and response
URIs, and a certificate made for the host name (step 4).

The tunnel operator terminates TLS and can read what passes. An encrypted
response (the default) stays encrypted up to the relay; an unencrypted one
(`--no-encryption`) and the result page do not.

## 3. Register the test issuer

Write local trust data ([format](../reference/trust-pack.md)) that names the
issuer of your test credential, the credential type, and which claim counts
as "is a student".

The relay does not start without trust data, and the request it sends is
made from it. To find the type and the claim identifiers, inspect a copy of
the credential:

```console
$ vchecklib inspect credential.txt --json | jq '{format, credentialTypes, claims: [.claims[].id]}'
```

```json
{
  "schemaVersion": 1,
  "packId": "wallet-test",
  "version": 1,
  "issuedAt": "2026-12-01T00:00:00Z",
  "profiles": [
    { "id": "test", "attributes": { "studentEligibility": { "claim": "is_student", "equals": true } } }
  ],
  "issuers": [
    {
      "id": "test-issuer",
      "credentialIssuer": "https://issuer.example.org",
      "displayName": "Test issuer",
      "certificates": ["MIIB...base64 DER of the issuer's CA or signer certificate..."],
      "credentials": [
        { "format": "dc+sd-jwt", "type": "https://issuer.example.org/student_id", "profile": "test" }
      ]
    }
  ]
}
```

- **`certificates` or `keys`.** An SD-JWT VC with an `x5c` header and every
  mdoc need `certificates`; an SD-JWT VC signed with a bare key needs `keys`
  (the issuer's public JWK) and the exact `credentialIssuer`. For an SD-JWT
  VC, the last entry of `x5c` in the header is a certificate you can
  register, already base64 DER:

  ```console
  $ cut -d. -f1 credential.txt | tr '_-' '/+' | base64 -d 2>/dev/null | jq -r '.x5c[-1]'
  ```

  Registering a certificate taken from the credential itself proves nothing
  about the issuer. That is acceptable for an interoperability test and
  for nothing else.
- **The student claim.** The built-in policies need an attribute
  `studentEligibility`. If your test credential is not a student
  credential, map any claim it has, with the value it has: for an mdoc,
  `{ "claim": "org.iso.18013.5.1/age_over_18", "equals": true }`. This
  tests the protocol, not the meaning.
- **mdoc claims** are written `<namespace>/<element>`, and `type` is the
  document type.

## 4. Decide how the verifier identifies itself

| Wallet accepts | Start the relay with | Client Identifier |
|---|---|---|
| Unsigned requests | nothing more | `redirect_uri:` + the response URI |
| Signed requests, any certificate it is told to trust | `--signing-key`, `--certificate` | `x509_hash:` + hash of the certificate (HAIP) |
| Signed requests, certificate for the verifier's host name | the same, and `--client-id x509_san_dns:HOST` | `x509_san_dns:HOST` |

For a signed request you need an ECDSA P-256 key and a certificate issued by
a CA, not self-signed (wallets refuse those, and so does the SDK). For a
test, make both; `HOST` is the host name of your public address:

```console
$ HOST=random-words.trycloudflare.com
$ openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca-key.pem
$ openssl req -x509 -new -key ca-key.pem -subj "/CN=Test Verifier CA" -days 30 \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.pem
$ openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out verifier-key.pem
$ openssl req -new -key verifier-key.pem -subj "/CN=$HOST" -out verifier.csr
$ printf 'subjectAltName=DNS:%s\nkeyUsage=critical,digitalSignature\n' "$HOST" > verifier.ext
$ openssl x509 -req -in verifier.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 30 \
    -extfile verifier.ext -out verifier-chain.pem
```

`verifier-key.pem` (PKCS#8) and `verifier-chain.pem` (the leaf; the root
stays out of the chain) go to the relay. `ca.pem` goes to the wallet as a
trusted verifier CA. How, and whether it is possible at all, depends on the
wallet: a development build, a settings screen, or a trust list of the
ecosystem you would have to be enrolled in. Wallets may also require more of
the certificate than this (extended key usage, a registration certificate).
If a wallet that enforces trust in the verifier cannot be told to trust your
CA, a signed request cannot be tested with it. A development wallet may
report the untrusted certificate and go on; that tests the protocol, and
not that a strict wallet would accept you.

## 5. Run the relay

```console
$ cargo run -p vchecklib --example relay_server -- \
    --public-url https://random-words.trycloudflare.com \
    --policy student.eligibility --local-trust trust.json \
    --signing-key verifier-key.pem --certificate verifier-chain.pem
```

| Option | Meaning |
|---|---|
| `--public-url URL` | the HTTPS origin wallets reach the relay at |
| `--listen ADDR` | default `127.0.0.1:8080` |
| `--policy`, `--institution`, `--allow-static` | as for `vchecklib verify`. Nobody compares a face here, so `student.person` ends as `incomplete`, `HUMAN_CHECK_REQUIRED` |
| `--local-trust FILE`, `--trust-pack FILE` with `--pack-key FILE` | whom to trust; repeatable |
| `--signing-key FILE`, `--certificate FILE` | sign requests; without them the request is unsigned |
| `--client-id ID` | instead of the default of the table above |
| `--request-uri-post` | offer `request_uri_method=post` |
| `--dcql FILE` | a query of your own instead of the policy's |
| `--no-encryption` | ask for `direct_post` instead of `direct_post.jwt` |
| `--no-trusted-authorities` | leave `trusted_authorities` out of the query made for the policy. A query given with `--dcql` is sent as it is |
| `--endpoint URL` | start of the request link: `openid4vp://` (default), `haip-vp://`, or a wallet's HTTPS address |
| `--lifetime SECONDS` | how long the request object is served; default 300. A response is taken for 60 seconds longer (the clock skew) |
| `--fetch-status` | fetch status lists with `curl`. Without it, a credential that names a status list ends as `incomplete` |
| `--dump DIR` | write every transaction, the first five raw responses of each and the status lists fetched for them to `DIR` (step 7) |

Then:

1. Open `https://<public address>/` and press **Start a request**.
2. Same device: open the page in the phone's browser and tap **Open in a
   wallet on this device**. Another device: scan the QR code (shown when
   `qrencode` is installed; otherwise make one from the link on your own
   machine, not with an online service).
3. Consent in the wallet. The page refreshes by itself and shows the
   verdict and the full report. The wallet is not sent back to the page:
   return to the browser yourself.

The terminal shows every HTTP request with the wallet's `User-Agent`, the
DCQL query of each request, and one line per response with its verdict.
That log names request identifiers; keep it on your machine.

## 6. What to try

Run each case once per wallet and format, and note the verdict and code.
"Expected" assumes a credential the trust data registers; one that names a
status list also needs `--fetch-status` to be `accepted`.

| Case | How | Expected |
|---|---|---|
| Presentation, defaults | as above | `accepted`, `RESPONSE_SATISFIES_REQUEST` |
| Unencrypted response | `--no-encryption` | `accepted` |
| Request fetched with POST | `--request-uri-post` | terminal shows `POST /request/…`; `accepted` |
| Without `trusted_authorities` | `--no-trusted-authorities` | `accepted`; compare which credentials the wallet offers with and without |
| User declines | refuse in the wallet | `rejected`, `RESPONSE_ERROR_RETURNED`, or no response at all |
| Too late | `--lifetime 30`; scan at once, consent after more than 90 seconds | the wallet refuses the expired request, or `rejected`, `TRANSACTION_EXPIRED`. Between 30 and 90 seconds a response is still taken |
| Replay | with `--dump`, post a captured response again: `curl --data-binary @captures/ID.response-1.txt https://<public address>/response/ID` | the session page adds `rejected`, `TRANSACTION_ALREADY_USED` |
| Issuer not registered | trust data that registers another issuer, and with `--dcql` the query the relay printed when the issuer was registered | `incomplete`, `RESPONSE_CREDENTIAL_INCOMPLETE`; the credential says `ISSUER_NOT_TRUSTED` |
| Revoked SD-JWT VC, if the issuer can revoke | `--fetch-status` | `rejected`; the credential says `STATUS_REVOKED`. Status references in an mdoc are not supported |

## 7. Capture and replay

With `--dump DIR` the relay writes `<id>.transaction.json` when a request
starts and `<id>.response-<n>.txt` for the first five POSTs. With
`--fetch-status` it also writes each status list it fetched for such a
response, `<id>.response-<n>.resource-<k>.bin`, and an index of them,
`<id>.response-<n>.resources.json`: the URL, the file and `fetchedAt` of
each. The CLI evaluates all of it again, offline. Give it the time of the original run,
`verifiedAt` of the report on the session page, or the transaction will have
expired:

```console
$ cp captures/ID.transaction.json replay.json
$ vchecklib response captures/ID.response-1.txt --transaction replay.json \
    --policy student.eligibility --local-trust trust.json --now 2026-12-26T09:40:00Z --json
```

`vchecklib response` marks `replay.json` as used when the response belongs
to it; copy the capture again for another run. If the run fetched a status
list, give the replay the list that was dumped, under the URL and with the
age the index records. This prints the options, quoted for the shell; `now`
is the `--now` of the replay:

```console
$ jq -r --arg now 2026-12-26T09:40:00Z '.[] | ["--resource-age",
    ((($now | fromdateiso8601) - .fetchedAt) | tostring),
    "--resource", (.url + "=captures/" + .file)] | @sh' captures/ID.response-1.resources.json
```

Use the dumped list, not a fresh download: a list fetched later says what is
true later, and a token whose `iat` is more than the clock skew (60 seconds)
after `--now` is refused (`STATUS_LIST_INVALID`); some issuers date the
token at every download. `--resource-age SECS` applies to the `--resource`
options after it; without it a list counts as fetched at `--now`, which may
make a list look fresher than it was. Without `--fetch-status` no list is
fetched, and no list or index is dumped: the replay ends as `incomplete`, as
the run did, and without `--json` the CLI prints the URL it would need. This is how to look into a failure without the wallet, and how
to turn a wallet's response into a regression test.

A captured transaction holds the key that decrypts its response, a
response holds the presented claims, and the URL of a status list may
identify the holder. On Unix the files are readable by you alone;
delete them when done. To contribute a capture to `test-vectors/interop/`,
follow its README: synthetic data only, with the wallet and version recorded.

## 8. When it does not work

Read the terminal first: which requests arrived tells you how far the
wallet got.

| What you see | Likely cause | Try |
|---|---|---|
| The wallet does not open, or rejects the link | It does not handle the scheme, or wants its own | `--endpoint haip-vp://` or the wallet's HTTPS address |
| No `GET /request/…` after scanning | The wallet rejects the Client Identifier prefix before fetching, or cannot reach the address | another row of the table in step 4; open the public address in the phone's browser |
| `GET /request/…` arrives, then the wallet shows an error | It does not trust the certificate, or wants more of it; or it refuses something in the request | install `ca.pem`; `x509_san_dns`; `--no-trusted-authorities`; a simpler `--dcql` |
| The wallet finds no matching credential | The query does not match what it holds: type, claim paths, or the named authority | compare the `dcql_query` in the terminal with the credential; `--no-trusted-authorities` |
| No `POST /response/…` | The wallet stopped at consent or failed silently | the wallet's own log |
| `RESPONSE_DECRYPTION_FAILED` | The wallet encrypted with an algorithm or key other than the offered one | `--no-encryption` to see whether the rest works; keep the capture |
| `RESPONSE_STATE_MISMATCH` | The response carries no `state` or another one | keep the capture: where a wallet puts `state` is an open interoperability point |
| `RESPONSE_NOT_ENCRYPTED` | The wallet ignored `direct_post.jwt` | `--no-encryption` |
| `NONCE_MISMATCH`, `AUDIENCE_MISMATCH` on the credential | The Key Binding JWT names something else as nonce or audience (the SDK expects the whole Client Identifier, prefix included) | keep the capture |
| `HOLDER_PROOF_INVALID` on an mdoc | The wallet signed another session transcript (client identifier, nonce, response URI, encryption key) | keep the capture |
| `DCQL_TRUSTED_AUTHORITY_NOT_MATCHED` | `failed`: the issuer's signer certificate has no authority key identifier, or another CA issued it. `unknown`, beside `ISSUER_NOT_TRUSTED`: the issuer is not registered, so no certificate was validated and none could be compared; fix the trust data first | `--no-trusted-authorities`; see [OpenID4VP](../reference/openid4vp.md#naming-the-issuers-authorities) |
| `incomplete`, `ISSUER_NOT_TRUSTED` | The issuer is not in the trust data, or `credentialIssuer` differs from the credential's `iss` (one issuer may use several: compare `iss` of each credential) | step 3 |
| `ISSUER_NOT_AUTHORIZED_FOR_TYPE`, `PROFILE_NOT_AVAILABLE` | `type` or `profile` of the credential rule does not match | step 3 |
| `incomplete`, `STATUS_RESOURCE_REQUIRED` | The credential has a status list and it was not fetched | `--fetch-status`; the terminal names the host if the download failed |
| "refused a request … (411)" or "(413)" in the terminal | A chunked request body, or one over 2 MiB | note the wallet; the relay reads neither |

"Keep the capture" means the SDK and the wallet disagree about the
specification. The capture decides who is right, and becomes a test either
way.

## 9. Record the result

Interoperability claims in this repository are made only from recorded
runs. For each wallet, note:

| | |
|---|---|
| Wallet, version, platform | |
| Date, vchecklib commit | |
| Credential format and issuer software | |
| Request | signed or unsigned, Client Identifier prefix, GET or POST |
| Response | encrypted or not; where `state` was |
| Each case of step 6 | verdict and code; capture file if it failed |
| What had to be switched off to make it work | |

Then update "Interoperability" in [OpenID4VP](../reference/openid4vp.md) and
item 12 of [roadmap status](../roadmap-status.md).

## Other test partners

The OpenID Foundation's conformance suite has tests for OpenID4VP verifiers
in which the suite plays the wallet. It needs the same things as a wallet: a
public HTTPS address and, for signed requests, a certificate it is
configured to trust. Check the suite's own documentation for the current
test plans and their configuration; nothing here has been run against it.

## What the relay leaves out

It is an example of the protocol, not of a deployment:

- **Storage.** Sessions are in memory and handled one at a time, which is
  what makes "load, verify, store" atomic here. A real verifier stores the
  transaction in a database, locks it per transaction, and writes the used
  state back before acting on the verdict.
- **Who may start a request and read a result.** Here: anyone with the
  address, and anyone with the session URL. A real verifier ties both to its
  own user session.
- **The way back from the wallet.** The relay answers the wallet's POST with
  `{}`. A same-device flow should return a `redirect_uri` with a fresh
  response code and check it against the browser session (OpenID4VP 8.2);
  without that, nothing binds the response to the browser that asked.
- **Fetching status lists.** `--fetch-status` hands the URL to `curl` with
  HTTPS only, no redirects, ten seconds and one megabyte per list (a curl
  older than 8.4 enforces the size only after the download). Other requests
  wait meanwhile. It does not stop a trusted issuer from naming a host
  inside your network.
- **Human checks.** `human_check_confirmed` is never set.
- **HTTP.** One request per connection, no TLS, no chunked bodies.
