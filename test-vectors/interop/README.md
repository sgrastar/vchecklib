# Interoperability samples

Responses of wallets that other people wrote, to credentials of issuers that
other people wrote, captured with the relay example and replayed offline by the test
`interop_response_cases` (`crates/vchecklib/tests/fixtures.rs`).

`manifest.json` lists the cases in the format of `../manifest.json`, with one
two differences. Each case has its own `nowUnix`, the time the response was
received, because a captured transaction expires and a captured status list
is dated. And `resourcesToFetch` states what the response asks the host to
fetch before any resource is supplied.

These samples show that the SDK agreed with the software named below in the
runs named below. They are not a certification of either side.

## `eudi-dev-wallet/`

| | |
|---|---|
| Wallet and issuer | EUDI Dev Wallet (eudi-dev) v3.15.1, its public demo at `https://eudi-test.dev/` and the demo issuer built into it. An unofficial open source project (Apache-2.0), not the EU reference wallet |
| Date | 2026-12-27 |
| vchecklib | commit `d4c8856`, core 0.1.0; the mdoc sample was taken again after `1cb1bbc`, with status references in an mdoc evaluated |
| How | the relay example behind a tunnel, as in [testing against a real wallet](../../docs/guides/wallet-testing.md), with `--dump`. For the SD-JWT VC runs the status list was downloaded by hand before the four runs that use it; for the mdoc run the relay dumped the list it fetched (JWT form), and the CWT form was downloaded by hand 13 seconds before |
| Specifications | OpenID4VP 1.0 with DCQL; SD-JWT VC (`dc+sd-jwt`); ISO/IEC 18013-5 mdoc with the OpenID4VP handover; Token Status List |
| Request | signed, `x509_hash:`, a certificate from a CA made for the test |
| Responses | seven: six presentations and one denial. Ten cases: one response is evaluated against two sets of trust data, and the mdoc response with its status list in JWT form, in CWT form and without it |
| Personal data | none. The credentials are the demo's samples (the sample identity of the EUDI PID rulebook, described by the demo as not a real identity), and each presentation discloses one claim, `issuing_country` |
| Redistribution | output of an Apache-2.0 demo, made from synthetic data for this purpose |

| Case | What it is | Result |
|---|---|---|
| `interop-eudi-dev-sdjwt` | SD-JWT VC PID, request fetched with GET, encrypted response (`state` inside the JWE, `A256GCM`) | `accepted`, `STATUS_VALID` |
| `interop-eudi-dev-sdjwt-unencrypted` | the same with `direct_post` | `accepted` |
| `interop-eudi-dev-sdjwt-post` | the same with the request object fetched with POST | `accepted` |
| `interop-eudi-dev-sdjwt-revoked` | a PID issued by the demo issuer and revoked in the wallet | `rejected`, `STATUS_REVOKED` |
| `interop-eudi-dev-denied` | the user denied the request: an encrypted error response | `rejected`, `RESPONSE_ERROR_RETURNED` |
| `interop-eudi-dev-sdjwt-other-trust-anchor` | the PID against trust data that registers its issuer identifier with a certificate of another authority | `incomplete`: `CERTIFICATE_NOT_ANCHORED`, `ISSUER_NOT_TRUSTED`; the query check is `unknown` |
| `interop-eudi-dev-sdjwt-issuer-identifier-not-registered` | the response of the revoked case against trust data that registers the right certificates under the issuer's other identifier (the demo issues as `https://eudi-test.dev` and as `https://eudi-test.dev/issuer`) | `incomplete`: `SIGNATURE_VALID`, `ISSUER_NOT_TRUSTED`; the status list is not asked for |
| `interop-eudi-dev-mdoc` | mdoc PID, whose MSO refers to a status list (`status_list` with `idx`, `uri` and a `certificate`); the list as the server sends it without an `Accept` header, a JWT | `accepted`: issuer signature, digests, session transcript and device signature pass, `STATUS_VALID` |
| `interop-eudi-dev-mdoc-cwt-status-list` | the same response with the list in CWT form (`Accept: application/statuslist+cwt`) | `accepted`, `STATUS_VALID` |
| `interop-eudi-dev-mdoc-status-list-not-supplied` | the same response without a list | `incomplete`: `STATUS_RESOURCE_REQUIRED`, and the URL is named |

What the samples do not show:

- **Meaning.** A PID has no student claim. The trust data maps
  `issuing_country` = `NL` to the attribute the policy reads, so that the
  protocol can be exercised.
- **Who the issuer is.** The certificates in `trust*.json` were taken from
  the demo itself.
- **A wallet that enforces verifier trust.** The demo runs in a debug mode:
  it reported that the verifier's certificate chains to no trusted authority
  and that the request carries no registration certificate, and went on. A
  wallet in a strict mode would have refused.
- `x509_san_dns:`, unsigned requests, and any other wallet.

Files: `transaction-*.json` (holds the key that decrypts its response, as
the transactions in `../openid4vp/` do), `response-*.txt` (the body the
wallet posted), `statuslist.jwt` (for the SD-JWT VC runs),
`statuslist-mdoc.jwt` and `statuslist-mdoc.cwt` (for the mdoc run), and the
trust data of each run.

## Adding a sample

Record next to it: the producing software and version, the date, how it was
obtained, the specification revision it claims to follow, and confirmation
that it contains no real personal data and may be redistributed. Give the case the time of the response, and use
the status list the relay dumped for it (`--fetch-status --dump`), not a
later download: a token whose `iat` is more than the clock skew (60 seconds)
after the time of the case is refused, and this issuer dates the token at
every download. The `age` of the resource is the time of the case minus
`fetchedAt`. (The SD-JWT VC samples above were taken before the relay dumped
lists; their list was downloaded by hand before the runs. The mdoc sample
uses the list the relay dumped.)
