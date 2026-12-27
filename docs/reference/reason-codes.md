# Reason codes

Every check in a report carries exactly one reason code. Codes are stable
strings: they are added in later versions, never renamed or reused.
Consumers must tolerate codes they do not know and fall back to the check
`state`.

The machine-readable list is [reason-codes.txt](reason-codes.txt), generated
from the core and compared in CI. "Typical state" is the state the code
normally appears with. A few codes appear on more than one check or with a
different state depending on context; the state in the report is authoritative.

This release defines 146 codes.

## Format and input

| Code | Check | Typical state | Meaning |
|---|---|---|---|
| `FORMAT_RECOGNIZED` | format | passed | The input is a supported format and is well formed. |
| `FORMAT_UNRECOGNIZED` | format | unknown | The input matches no known credential format. |
| `FORMAT_NOT_ENABLED` | format | unknown | The format is known but was compiled out of this build (Cargo feature). |
| `INPUT_EMPTY` | format | failed | The input is empty or only whitespace. |
| `INPUT_TOO_LARGE` | format | failed | The input exceeds `max_input_bytes`. |
| `INPUT_IS_URL` | format | unknown | The input is a URL. vchecklib never fetches a URL it was handed as text. |
| `INPUT_IS_PRESENTATION_REQUEST` | format | unknown | The input is a presentation or device-engagement request URI (`openid4vp:`, `mdoc:`, ...), not a credential. |
| `INPUT_IS_ENCRYPTED` | format | unknown | The input is a compact JWE. Decryption is not part of inspect. |
| `JWT_NOT_A_CREDENTIAL` | format | unknown | A well-formed JWT that is not a credential or presentation (for example an ID token). |
| `MALFORMED_JWS` | format | failed | Not a valid compact JWS. |
| `MALFORMED_JSON` | format | failed | Invalid JSON, or JSON of the wrong shape. |
| `JSON_DUPLICATE_KEY` | format | failed | A JSON object contains the same member name twice. |
| `NESTING_TOO_DEEP` | format | failed | Nesting exceeds `max_depth`. |
| `MALFORMED_BASE64` | format | failed | Invalid base64url: padding, foreign characters or non-canonical trailing bits. |
| `MALFORMED_SD_JWT` | format | failed | The SD-JWT structure is invalid. |
| `MALFORMED_DISCLOSURE` | format | failed | A disclosure is not a valid JSON array of the required form. |
| `MALFORMED_CBOR` | format | failed | Invalid or truncated CBOR, indefinite-length items, or trailing data. |
| `CBOR_DUPLICATE_KEY` | format | failed | A CBOR map contains the same key twice. |
| `MALFORMED_COSE` | format | failed | The COSE_Sign1 structure is invalid. |
| `MALFORMED_MDOC` | format | failed | The mdoc structure (IssuerSigned, MSO, DeviceResponse) is invalid. |
| `MALFORMED_CREDENTIAL` | format | failed | A required member of the credential is missing or has the wrong type. |
| `LIMIT_EXCEEDED` | format | failed | A resource limit other than size or depth was exceeded (disclosures, CBOR items, certificates, embedded credentials). |
| `UNSUPPORTED_TYP` | format | unknown | The JOSE `typ` is not one vchecklib processes. Includes a JWT that carries a `vc` or `vp` claim under a `typ` other than `JWT`, `vc+jwt` or `vp+jwt`. |
| `UNSUPPORTED_LEGACY_VC_SD_JWT` | format | unknown | `typ: vc+sd-jwt`, which is ambiguous between superseded SD-JWT VC drafts and W3C VC-JOSE-COSE. |
| `UNSUPPORTED_CRITICAL_HEADER` | format | unknown | A `crit` header is present. No critical extension is understood. |
| `UNSUPPORTED_SD_ALG` | format | unknown | `_sd_alg` names a hash other than SHA-256, SHA-384 or SHA-512. |
| `UNSUPPORTED_DIGEST_ALGORITHM` | format | unknown | The mdoc `digestAlgorithm` is not supported. |
| `UNSUPPORTED_CRYPTOSUITE` | format | unknown | A Data Integrity cryptosuite other than `eddsa-jcs-2022`. |
| `UNSUPPORTED_PROOF_TYPE` | format | unknown | A proof type other than `DataIntegrityProof`. |
| `UNSUPPORTED_MULTIPLE_PROOFS` | format | unknown | Proof sets and proof chains are not supported. |
| `UNSUPPORTED_MDOC_VERSION` | format | unknown | An MSO or DeviceResponse version other than 1.0. |
| `UNSUPPORTED_CREDENTIAL_PROFILE` | format | unknown | A recognized format in a variant that is not supported. |
| `HOLDER_MISMATCH` | format | failed | A JWT presentation whose `iss` and `holder` name different parties. |
| `ISSUER_MISMATCH` | format | failed | Two places that must name the same issuer disagree (for example JWT `iss` and the credential `issuer`). |

## Issuer signature

| Code | Check | Typical state | Meaning |
|---|---|---|---|
| `SIGNATURE_VALID` | issuer_signature | passed | The issuer signature verifies. Read `signature.keySource` to learn whose key was used. |
| `SIGNATURE_INVALID` | issuer_signature, disclosed_claims_integrity | failed | The signature does not verify with any candidate key. On the integrity check: the signature protecting the claims failed. |
| `SIGNATURE_MISSING` | issuer_signature, disclosed_claims_integrity | failed | The credential is not secured at all (a W3C credential without proof). |
| `ALGORITHM_NOT_ALLOWED` | issuer_signature | failed | `none` or a MAC algorithm. Never acceptable for a credential. |
| `ALGORITHM_UNSUPPORTED` | issuer_signature | unknown | An algorithm this build does not implement. The verdict becomes `unsupported`. |
| `KEY_NOT_AVAILABLE` | issuer_signature | unknown | No key was supplied for this issuer and none could be derived offline. |
| `KEY_ALGORITHM_MISMATCH` | issuer_signature, holder_binding | failed | Keys are available, but none is of the type the algorithm requires. On `holder_binding` for mdoc: the device key is restricted (`alg`, `key_ops`) to another algorithm or use. |
| `KEY_INVALID` | issuer_signature | failed | Key material in the credential is malformed or too weak (RSA below 2048 bits). On `holder_binding`: the `cnf` key or the mdoc device key is malformed. |
| `KEY_TYPE_UNSUPPORTED` | issuer_signature | unknown | The key is of a type or curve that is not supported (for example a P-256 `did:key`). |
| `SIGNATURE_VALID_KEY_NOT_BOUND_TO_ISSUER` | issuer_signature | unknown | The signature verifies under a key that is not shown to belong to the stated issuer. |
| `CERTIFICATE_CHAIN_INVALID` | issuer_signature, holder_binding | failed | With trust anchors configured: on the way to an anchor the embedded certificates are out of order, one is not signed by the next, or a certificate that issued another is not a CA, lacks `keyCertSign`, or exceeds a path length constraint. Reported even if another key would verify the signature. |
| `CERTIFICATE_EXPIRED` | issuer_signature, holder_binding | failed | A certificate on the path to a trust anchor has expired at the verification time. |
| `CERTIFICATE_NOT_YET_VALID` | issuer_signature, holder_binding | failed | A certificate on the path to a trust anchor is not yet valid at the verification time. |
| `CERTIFICATE_NOT_ANCHORED` | issuer_signature, holder_binding | unknown | Trust anchors are configured, and the signature verifies with the key of an embedded certificate whose chain reaches none of them. |
| `CERTIFICATE_CHAIN_UNSUPPORTED` | issuer_signature, holder_binding | unknown | The chain uses a certificate signature algorithm, key type or critical extension that is not processed. |
| `MALFORMED_CERTIFICATE` | issuer_signature, holder_binding | failed | The embedded certificate cannot be parsed. |
| `PROOF_PURPOSE_MISMATCH` | issuer_signature | failed | A Data Integrity proof whose `proofPurpose` is not `assertionMethod` (or `authentication` for a presentation). |
| `PROOF_CONTEXT_MISMATCH` | issuer_signature | failed | The proof `@context` is not a prefix of the document `@context`. |
| `MALFORMED_PROOF` | issuer_signature | failed | The proof object is invalid, or the document cannot be canonicalized because it contains an integer a double cannot represent exactly (beyond 2^53). |
| `SEE_EMBEDDED_CREDENTIALS` | issuer_signature and others | not_applicable | A presentation container. The check is reported per credential in `embedded`. |

## Claim integrity

| Code | Check | Typical state | Meaning |
|---|---|---|---|
| `DISCLOSURES_VALID` | disclosed_claims_integrity | passed | Every SD-JWT disclosure matches exactly one digest signed by the issuer. |
| `CLAIMS_COVERED_BY_SIGNATURE` | disclosed_claims_integrity | passed | All claims are directly covered by the verified signature. |
| `DIGESTS_VALID` | disclosed_claims_integrity | passed | Every presented mdoc element matches its digest in the signed MSO. |
| `INTEGRITY_REQUIRES_SIGNATURE` | disclosed_claims_integrity | unknown | Digests are consistent, but the signature protecting them was not verified. |
| `UNREFERENCED_DISCLOSURE` | disclosed_claims_integrity | failed | A disclosure whose digest the issuer did not sign. |
| `DUPLICATE_DIGEST` | disclosed_claims_integrity | failed | The same digest appears more than once. |
| `DUPLICATE_DISCLOSURE` | disclosed_claims_integrity | failed | The same disclosure appears more than once. |
| `DISCLOSURE_CLAIM_CONFLICT` | disclosed_claims_integrity | failed | A disclosure would overwrite a claim that already exists at that level. |
| `DISCLOSURE_FORBIDDEN_CLAIM` | disclosed_claims_integrity | failed | A claim that must not be selectively disclosable (`iss`, `exp`, `cnf`, `vct`, ...) arrived through a disclosure, or a disclosure uses a reserved name. |
| `DIGEST_MISMATCH` | disclosed_claims_integrity | failed | An mdoc element does not match its signed digest. |
| `DIGEST_MISSING` | disclosed_claims_integrity | failed | An mdoc element has no digest in the MSO. |
| `DOCTYPE_MISMATCH` | disclosed_claims_integrity | failed | The document `docType` differs from the one in the signed MSO. |

## Time validity

| Code | Check | Typical state | Meaning |
|---|---|---|---|
| `WITHIN_VALIDITY` | time_validity | passed | The verification time is within the stated validity period, allowing for clock skew. |
| `EXPIRED` | time_validity | failed | The validity period has ended. |
| `NOT_YET_VALID` | time_validity | failed | The validity period has not started. |
| `NO_VALIDITY_INFO` | time_validity | not_applicable | The credential states neither a start nor an end of validity. |
| `INVALID_TIME_CLAIM` | time_validity | failed | A validity value is missing where required or is not a valid timestamp. |

## Holder and presentation binding

| Code | Check | Typical state | Meaning |
|---|---|---|---|
| `NO_PRESENTATION` | presentation_binding | not_applicable | The input is a credential, not a presentation. |
| `PRESENTATION_BINDING_VALID` | presentation_binding | passed | The holder proof passed and is bound to the nonce and audience the caller expected, or (mdoc) the device signature covers the supplied SessionTranscript. |
| `NONCE_MISMATCH` | presentation_binding | failed | The holder proof is not bound to the expected nonce (JWT `nonce`, Data Integrity `challenge`). |
| `AUDIENCE_MISMATCH` | presentation_binding | failed | The holder proof is not addressed to the expected audience (JWT `aud`, Data Integrity `domain`). |
| `PRESENTATION_PROOF_TIME_INVALID` | presentation_binding | failed | The holder proof is dated in the future, is older than the caller allows, or states no creation time although a maximum age was required. |
| `PRESENTATION_CONTEXT_REQUIRED` | presentation_binding | unknown | The holder proof is valid, but the caller did not supply both the expected nonce and the expected audience. For mdoc: no verified device signature over a SessionTranscript. |
| `HOLDER_PROOF_VALID` | holder_binding | passed | The holder proof verifies with the bound key, and the issuer signature that vouches for that key (SD-JWT VC `cnf`, mdoc device key) verified as well. For a W3C presentation: the presentation is signed by the stated holder; whether the holder is the subject of each credential is not evaluated. |
| `HOLDER_PROOF_INVALID` | holder_binding, presentation_binding | failed | The holder proof does not verify with the bound key. For mdoc this includes a device signature made over a different SessionTranscript. |
| `HOLDER_PROOF_MALFORMED` | holder_binding | failed | The holder proof is structurally invalid. |
| `HOLDER_PROOF_NOT_PRESENTED` | holder_binding | unknown | The credential is bound to a holder key, but no proof of possession was presented. |
| `HOLDER_KEY_MISSING` | holder_binding | failed | A holder proof was presented, but the credential names no holder key. |
| `HOLDER_KEY_NOT_AUTHENTICATED` | holder_binding | unknown | The holder proof verifies with the key in the credential (SD-JWT VC `cnf`, mdoc device key), but the issuer signature that vouches for that key was not verified. |
| `HOLDER_KEY_NOT_AVAILABLE` | holder_binding | unknown | The holder key is referenced in a way that cannot be resolved offline. |
| `SD_HASH_MISMATCH` | holder_binding | failed | The Key Binding JWT was made for a different set of disclosures. |
| `NO_HOLDER_BINDING` | holder_binding | not_applicable | The credential is not bound to a holder key. |
| `DEVICE_MAC_NOT_SUPPORTED` | holder_binding | unknown | The mdoc device authenticated with a MAC, which can only be checked with the reader's session key. |
| `DEVICE_AUTH_NOT_VERIFIED` | holder_binding | unknown | mdoc device authentication is present, but the caller supplied no SessionTranscript. |

## Issuer trust (`verify`)

| Code | Check | Typical state | Meaning |
|---|---|---|---|
| `ISSUER_TRUSTED` | issuer_trust | passed | The issuer signature verified with key material of an issuer registered in the trust store, and that issuer is registered for this format and credential type. |
| `ISSUER_NOT_TRUSTED` | issuer_trust | unknown | No registered issuer's key, certificate or DID verifies the credential. Includes a signature that verifies only with key material the credential brings along. |
| `ISSUER_NOT_AUTHORIZED_FOR_TYPE` | issuer_trust | failed | The issuer is registered, but not for this format and credential type. |
| `TRUST_PACK_EXPIRED` | issuer_trust | unknown | Every loaded trust pack is expired or not yet valid at the verification time. |
| `TRUST_STORE_REQUIRED` | issuer_trust | unknown | The verifier has no trust store. |
| `TRUST_REQUIRES_SIGNATURE` | issuer_trust | unknown | The issuer signature failed, so trust was not evaluated. |

## Credential status (`verify`)

| Code | Check | Typical state | Meaning |
|---|---|---|---|
| `STATUS_VALID` | credential_status | passed | A status list signed by the trusted issuer says the credential is valid. |
| `STATUS_REVOKED` | credential_status | failed | The status list says the credential was revoked (Token Status List `INVALID`, Bitstring `revocation`). |
| `STATUS_SUSPENDED` | credential_status | failed | The status list says the credential is suspended. |
| `STATUS_INDEX_OUT_OF_RANGE` | credential_status | failed | The index in the credential lies outside the status list. |
| `STATUS_REQUIRED_MISSING` | credential_status | failed | The trust store requires a status reference for this credential type and the credential has none. |
| `STATUS_REFERENCE_MALFORMED` | credential_status | failed | The status reference breaks the rules of its specification. |
| `STATUS_RESOURCE_REQUIRED` | credential_status | unknown | The status list was not supplied. `required_resources` names its URL. |
| `STATUS_STALE` | credential_status | unknown | The supplied list was fetched longer ago than its `ttl` or the policy allows, or its fetch time lies in the future. |
| `STATUS_LIST_EXPIRED` | credential_status | unknown | The supplied list has expired. |
| `STATUS_LIST_INVALID` | credential_status | unknown | The supplied resource is not a usable status list: wrong type, for another URI or purpose, undecodable, too large, or shorter than the specification allows. |
| `STATUS_LIST_SIGNATURE_UNVERIFIED` | credential_status | unknown | The list is not signed by the trusted issuer of the credential. |
| `STATUS_METHOD_UNSUPPORTED` | credential_status | unknown | A status mechanism that is not evaluated: another mechanism (such as the identifier list of an mdoc), a multi-bit Bitstring entry, or a list that is not at an `https` URL. |
| `STATUS_VALUE_UNSUPPORTED` | credential_status | unknown | The list states an application-specific or unregistered status value. |
| `STATUS_REQUIRES_TRUSTED_ISSUER` | credential_status | unknown | The issuer is not trusted, so its status list was not consulted. |

A status that could not be established is `unknown`, which makes the verdict
`incomplete`. It is never reported as `passed`.

## Profile and human check (`verify`)

| Code | Check | Typical state | Meaning |
|---|---|---|---|
| `QUALIFICATION_MATCH` | profile_match | passed | The credential states a student status the profile accepts, with a validity basis that has not ended. |
| `QUALIFICATION_MISMATCH` | profile_match | failed | The disclosed, verified value is not one the profile accepts. |
| `QUALIFICATION_EXPIRED` | profile_match | failed | The `validUntil` attribute lies in the past. |
| `REQUIRED_CLAIM_NOT_DISCLOSED` | profile_match | unknown | A claim the policy needs was not disclosed or is not covered by a verified signature. Absence is not a negative answer. |
| `VALIDITY_BASIS_MISSING` | profile_match | unknown | Neither the credential nor a disclosed claim says until when the status holds. |
| `PROFILE_NOT_AVAILABLE` | profile_match | unknown | The issuer is not trusted, or the trust store defines no profile for this issuer and credential type. |
| `INSTITUTION_MISMATCH` | profile_match | failed | `student.institution`: the credential comes from a trusted issuer other than the one the policy names. |
| `VERIFY_PRESENTATION_UNSUPPORTED` | profile_match | unknown | The input is a container of credentials (a W3C presentation, a multi-document mdoc response). `verify` evaluates one credential; the verdict is `unsupported`. |
| `HUMAN_CHECK_REQUIRED` | human_check | unknown | The policy needs a person to compare the disclosed name or portrait with the presenter, and the caller has not confirmed it. |
| `HUMAN_CHECK_CONFIRMED` | human_check | passed | The caller states that a person made the comparison. vchecklib cannot observe it. |

## OpenID4VP response

These codes do not belong to one of the ten checks. The first group is the
`code` of a [response report](openid4vp.md#the-response-report); the second
is the `query.code` of one presented credential.

| Code | Verdict | Meaning |
|---|---|---|
| `RESPONSE_SATISFIES_REQUEST` | accepted | Every presented credential was accepted and the request is answered in full. |
| `RESPONSE_CREDENTIAL_REJECTED` | rejected | A presented credential was rejected by `verify`, or does not match its credential query. |
| `RESPONSE_CREDENTIAL_INCOMPLETE` | incomplete | Nothing failed, but something a presented credential needs could not be established. |
| `RESPONSE_CREDENTIAL_UNSUPPORTED` | unsupported | Nothing failed, but a presented credential is of a format or algorithm that is not supported. |
| `RESPONSE_MALFORMED` | rejected | The response parameters or `vp_token` cannot be read, or there is no `vp_token`. |
| `RESPONSE_ERROR_RETURNED` | rejected | The wallet answered with `error`. |
| `RESPONSE_NOT_ENCRYPTED` | rejected | The request asked for an encrypted response (`direct_post.jwt`) and this one carries presentations in the clear. |
| `RESPONSE_DECRYPTION_FAILED` | rejected | The encrypted response cannot be decrypted with the key of the transaction: another key, an unsupported algorithm, an invalid ephemeral key, or altered data. The transaction is not used up. |
| `RESPONSE_STATE_MISMATCH` | rejected | `state` is not the one of the transaction. The transaction is not used up. |
| `RESPONSE_UNEXPECTED_CREDENTIAL` | rejected | `vp_token` answers a credential query the request did not contain. |
| `RESPONSE_TOO_MANY_PRESENTATIONS` | rejected | Several presentations for a credential query without `multiple`. |
| `RESPONSE_REQUIRED_CREDENTIAL_MISSING` | rejected | A credential the request requires is not in the response. |
| `TRANSACTION_EXPIRED` | rejected | The response arrived after the request expired. |
| `TRANSACTION_ALREADY_USED` | rejected | A response to this transaction was evaluated before: a replay. |

`LIMIT_EXCEEDED` also appears here, for a response that is too large or has
too many presentations.

| Code | State | Meaning |
|---|---|---|
| `DCQL_MATCH` | passed | The credential is what its credential query asked for. A `trusted_authorities` entry of a type that is not evaluated (`etsi_tl`, `openid_federation`) does not prevent this; `query.detail` then names the type. |
| `DCQL_FORMAT_MISMATCH` | failed | The credential is of another format than the query. |
| `DCQL_TYPE_MISMATCH` | failed | The `vct` or `docType` is not one the query names. |
| `DCQL_CLAIM_MISSING` | failed | A requested claim is not disclosed. |
| `DCQL_CLAIM_VALUE_MISMATCH` | failed | A requested claim is disclosed with a value the query does not list. |
| `DCQL_FORMAT_UNSUPPORTED` | unknown | The query is for a format that is not evaluated in a response. |
| `DCQL_HOLDER_BINDING_NOT_VERIFIED` | failed, unknown | The query requires a holder proof bound to the request (the default) and none was verified. `failed` when no proof was presented at all; `unknown` when one was presented and could not be verified or failed, which the credential's own checks explain. |

| `DCQL_TRUSTED_AUTHORITY_NOT_MATCHED` | failed, unknown | The query names certificate authorities (`trusted_authorities`, type `aki`) and no certificate on the issuer's validated chain names one of them. `failed` when the issuer signature was verified; `unknown` when it was not, so that no chain was validated, or in a build without `x509`. |

`NOT_EVALUATED` appears as `query.code` when the presentation could not be
parsed as the requested format.

## Checks not evaluated by inspect

| Code | Check | Typical state | Meaning |
|---|---|---|---|
| `NOT_EVALUATED` | any | not_run | The check was not reached, usually because an earlier step stopped processing. |
| `TRUST_NOT_EVALUATED` | issuer_trust | not_run | `inspect` does not evaluate issuer trust. |
| `STATUS_NOT_PROVIDED` | credential_status | not_applicable | The credential carries no status reference. This is not evidence that it is unrevoked. |
| `STATUS_NOT_CHECKED` | credential_status | not_run | The credential references status information; `inspect` does not retrieve it. |
| `PROFILE_NOT_EVALUATED` | profile_match | not_applicable | No profile was selected. |
| `HUMAN_CHECK_NOT_REQUESTED` | human_check | not_applicable | No human comparison was requested. |
