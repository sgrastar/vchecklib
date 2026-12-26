# Report schema (version 1)

`Report::to_json()` in Rust, `VerificationReport.json` in Swift,
`vchecklib inspect --json` and `vchecklib verify --json` all produce this shape. Typed fields in each
language carry the same information.

## Example

```json
{
  "schemaVersion": 1,
  "verdict": "inspected",
  "format": "dc+sd-jwt",
  "formatProfile": "sd-jwt-vc-draft-22",
  "policyId": "inspect.generic",
  "policyVersion": 1,
  "issuer": { "id": "https://issuer.example.edu", "displayName": null, "nameSource": "self_asserted" },
  "credentialTypes": ["https://credentials.example.edu/student_id"],
  "signature": { "algorithm": "ES256", "keySource": "caller_supplied", "keyId": "issuer-es256-1", "certificate": null },
  "validity": { "issuedAt": "2026-04-01T00:00:00Z", "notBefore": null, "expiresAt": "2027-03-31T23:59:59Z" },
  "checks": [
    { "id": "format", "state": "passed", "code": "FORMAT_RECOGNIZED", "detail": null },
    { "id": "issuer_signature", "state": "passed", "code": "SIGNATURE_VALID", "detail": "verified with a key supplied by the caller" }
  ],
  "claims": [
    { "id": "student_eligibility", "value": true, "disclosed": true, "selectivelyDisclosed": true, "integrity": "verified" }
  ],
  "attributes": [],
  "embedded": [],
  "verifiedAt": "2026-12-26T00:00:00Z",
  "coreVersion": "0.1.0"
}
```

(`checks` is abbreviated; a real report always lists all ten. Values are
illustrative.)

## Fields

| Field | Type | Notes |
|---|---|---|
| `schemaVersion` | integer | `1` |
| `verdict` | string | `inspect`: `inspected` (nothing failed), `unsupported`, `rejected` (malformed input, or a check failed). `verify`: `accepted` (every check the policy requires passed), `incomplete` (nothing failed, but a required check is not `passed`), `rejected`, `unsupported`; never `inspected` |
| `format` | string or null | `dc+sd-jwt`, `mso_mdoc`, `jwt_vc_json`, `jwt_vp_json`, `vc+jwt`, `vp+jwt`, `ldp_vc`, `ldp_vp`; null when unrecognized |
| `formatProfile` | string or null | Specification revision applied, e.g. `sd-jwt-vc-draft-22`, `iso-18013-5-2021`, `w3c-vcdm-1.1-jwt`, `w3c-vcdm-2.0-jose`, `w3c-di-eddsa-jcs-2022`, `w3c-vcdm-unsecured` |
| `policyId`, `policyVersion` | string, integer | `inspect.generic` for `inspect`; `student.eligibility`, `student.institution` or `student.person` for `verify`. Version `1` |
| `issuer` | object or null | `id`, `displayName`, `nameSource` (`self_asserted`, `unvalidated_certificate`, `validated_certificate`, `trusted_registry`). Only `trusted_registry` reflects a trust decision: the name the trust pack registers for the issuer `verify` found trusted |
| `credentialTypes` | array of string | `vct`, mdoc `docType`, or W3C `type` values |
| `signature.algorithm` | string or null | JOSE name for JWS and COSE signatures (`ES256`, `EdDSA`, ...). For Data Integrity, the cryptosuite name (`eddsa-jcs-2022`) |
| `signature.keySource` | string or null | `caller_supplied`, `embedded_certificate`, `trusted_certificate`, `did_key`, `did_jwk`. Null when no key verified the signature |
| `signature.keyId` | string or null | `kid` or verification method |
| `signature.certificate` | object or null | `subject`, `issuer`, `notBefore`, `notAfter`, `serialHex` of the embedded leaf, and `chainValidated`: whether its chain validates to a caller-supplied trust anchor |
| `validity` | object | `issuedAt`, `notBefore`, `expiresAt`, each RFC 3339 UTC or null |
| `checks` | array, length 10 | Fixed order; see below |
| `claims` | array | Empty unless the `format` check passed. Under `rejected`, read each claim's `integrity` |
| `attributes` | array | `verify` only, and only for a trusted issuer: profile attributes as `{ "id", "value", "claim" }`, each read from a disclosed claim with `integrity: verified`. Always empty for `inspect` |
| `embedded` | array of report | One per credential inside a presentation |
| `verifiedAt` | string | The verification time that was used (RFC 3339 UTC) |
| `coreVersion` | string | Version of the core that produced the report |

### Check

`id` is one of `format`, `issuer_signature`, `disclosed_claims_integrity`,
`time_validity`, `issuer_trust`, `credential_status`, `presentation_binding`,
`holder_binding`, `profile_match`, `human_check`, in this order.
`state` is `passed`, `failed`, `unknown`, `not_applicable` or `not_run`.
`code` is a [reason code](reason-codes.md). `detail` is an optional English
sentence for developers: not stable, not localized, never containing claim
values.

### Claim

| Field | Notes |
|---|---|
| `id` | Path of the claim. SD-JWT VC: top-level name (`given_name`); nested values stay inside `value`. W3C: `credentialSubject.<name>`. mdoc: `<namespace>/<element>` |
| `value` | JSON value |
| `disclosed` | Always `true`; undisclosed claims are not listed and their number is not revealed |
| `selectivelyDisclosed` | The value, or part of it, arrived through a disclosure (SD-JWT) or is an individually digested element (mdoc) |
| `integrity` | `verified`: covered by an issuer signature that verified. `unverified`: consistent, but the signature was not verified. `failed`: the signature or the digest for this value failed |

Claims that only carry protocol structure (`iss`, `exp`, `cnf`, `vct`, `_sd`,
`_sd_alg`, ...) are reported through dedicated fields, not as claims.

### mdoc values in JSON

CBOR values without a JSON equivalent are represented as follows.

| CBOR | JSON |
|---|---|
| byte string | `{"_type": "bytes", "length": n, "base64url": "..."}` |
| tag 0 (tdate), tag 1 (epoch), tag 1004 (full-date) | the tagged content, e.g. `"2027-03-31"` |
| other tags | `{"_type": "tag", "tag": n, "value": ...}` |
| integers beyond 64 bits | decimal string |
| non-text map keys | the integer in decimal, or `0x` + hex of the encoded key. If two distinct keys would then share a name, the whole map becomes `{"_type": "map", "entries": [[key, value], ...]}` |
| `undefined`, simple values, non-finite floats | `null` |

## Stability

- Within `schemaVersion` 1: fields are never removed or retyped, and existing
  string values keep their meaning. New optional fields, new reason codes,
  new `format` and `formatProfile` values may be added. Consumers must ignore
  unknown fields and tolerate unknown reason codes.
- Removing or changing a field, or adding a verdict, check or state,
  increments `schemaVersion`.
- A report contains personal data (claim values). vchecklib does not store or
  transmit reports; what the host does with them is the host's
  responsibility. The original credential is never included.

## Response reports

`verify_response` returns a different object, marked `"kind":
"openid4vp_response"`: a verdict and a reason code for the response as a
whole, and one `verify` report per presented credential. It shares
`schemaVersion` and the stability rules above. See
[OpenID4VP](openid4vp.md#the-response-report).
