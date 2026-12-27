# Standards coverage

What vchecklib 0.1 implements, against which revision, and what it
deliberately does not. "Tested" names the evidence: **spec** means examples
published in the specification itself pass; **own** means fixtures generated
independently of the implementation pass; **interop** means responses
from independent wallets or issuers: so far the seven recorded in
`test-vectors/interop/` (six presentations and one denial), from one
development wallet.

Statements here describe this release. They are not a certification and not
a claim of conformance to any conformance test suite.

## Summary

| Area | Specification and revision | Status | Tested |
|---|---|---|---|
| JWS compact | RFC 7515 | supported (verification) | spec (A.2, A.3), own |
| JWK | RFC 7517, RFC 7518, RFC 8037 | public keys: EC P-256/P-384, OKP Ed25519, RSA | spec (RFC 8037 A.4), own |
| JWT | RFC 7519 | claims used by the credential formats | own |
| SD-JWT | RFC 9901 | supported | spec (5.1, 5.2, A.1–A.4), own |
| SD-JWT VC | draft-ietf-oauth-sd-jwt-vc-22 | supported, pinned to this draft | spec (RFC 9901 A.3), own |
| CBOR | RFC 8949 | definite-length subset required by mdoc | own |
| COSE | RFC 9052, RFC 9053 | `COSE_Sign1` verification | own |
| mdoc | ISO/IEC 18013-5:2021 | issuer data authentication; mdoc ECDSA / EdDSA device authentication | own |
| W3C VC Data Model 1.1, JWT encoding | W3C Recommendation 2022 | supported | own |
| W3C VC Data Model 2.0 with JOSE | VC-JOSE-COSE (W3C Recommendation 2025) | `vc+jwt`, `vp+jwt` | own |
| W3C Data Integrity | VC Data Integrity 1.0, EdDSA Cryptosuites 1.0 | `eddsa-jcs-2022` only | spec (B.3), own |
| JCS | RFC 8785 | supported | spec-derived unit tests, via B.3 |
| DID | did:key (Ed25519), did:jwk | offline resolution | own |
| X.509 | RFC 5280 | basic path validation against caller-supplied trust anchors; no revocation, name constraints or policies | own |

## Signature algorithms

| Algorithm | JOSE | COSE | Status |
|---|---|---|---|
| ECDSA P-256 / SHA-256 | ES256 | -7, -9 | supported |
| ECDSA P-384 / SHA-384 | ES384 | -35, -51 | supported |
| Ed25519 | EdDSA | -8, -19 | supported |
| RSASSA-PKCS1-v1_5 / SHA-256 | RS256 | -257 | supported, key >= 2048 bits |
| RSASSA-PSS / SHA-256 | PS256 | -37 | supported, key >= 2048 bits |
| `none`, HS256/384/512 | | | refused: `ALGORITHM_NOT_ALLOWED` |
| ES512, ES256K, Ed448, RS384/512, PS384/512, others | | | `ALGORITHM_UNSUPPORTED` |

Digests: SHA-256, SHA-384, SHA-512.

## SD-JWT VC (`dc+sd-jwt`)

| Feature | Status |
|---|---|
| `typ: dc+sd-jwt` | required |
| `typ: vc+sd-jwt` (earlier drafts) | `UNSUPPORTED_LEGACY_VC_SD_JWT` |
| Disclosures: object properties, array elements, recursive | supported |
| Decoy digests | supported (ignored, as specified) |
| `_sd_alg`: sha-256 (default), sha-384, sha-512 | supported |
| Rejection of unreferenced or duplicate disclosures, duplicate digests, claim name collisions, reserved names | supported |
| Non-selectively-disclosable claims (`iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `status`) | enforced |
| `nbf`, `exp` | evaluated with clock skew |
| `iat` | reported as `issuedAt`, also when selectively disclosed; not used for validity |
| Key Binding JWT: `typ: kb+jwt`, signature with `cnf.jwk`, `sd_hash` | supported; `holder_binding` passes only if the issuer signature covering `cnf` also verified |
| KB-JWT `nonce`, `aud`, `iat` freshness | checked against a caller-supplied `PresentationContext` (`NONCE_MISMATCH`, `AUDIENCE_MISMATCH`, `PRESENTATION_PROOF_TIME_INVALID`); `unknown` without one |
| `cnf` methods other than `jwk` | `HOLDER_KEY_NOT_AVAILABLE` |
| Issuer key from `x5c` | leaf key used; chain validated when the caller supplies trust anchors (see X.509 below) |
| Issuer key from JWT VC Issuer Metadata (`/.well-known/jwt-vc-issuer`) | not implemented (network) |
| `status` (Token Status List) | reference detected, not retrieved |
| Type metadata (`vct` resolution, `vct#integrity`, display, claim metadata) | not implemented |
| SD-JWT in JWS JSON serialization | not supported |

## ISO mdoc (`mso_mdoc`)

| Feature | Status |
|---|---|
| Input: `IssuerSigned`, `Document`, `DeviceResponse`; binary, base64url or hex | supported |
| `issuerAuth` COSE_Sign1, algorithms above | supported |
| Document signer certificate from `x5chain` (header 33) | leaf key used; chain validated when the caller supplies trust anchors. **The IACA certificate profile is not enforced** |
| MobileSecurityObject version 1.0 | supported |
| Value digests over the original `IssuerSignedItem` bytes | supported |
| `digestAlgorithm` SHA-256, SHA-384, SHA-512 | supported |
| `docType` consistency between document and MSO | enforced |
| `validityInfo` (`validFrom`, `validUntil`) | evaluated |
| Multiple documents in a `DeviceResponse` | one embedded report each |
| mdoc ECDSA / EdDSA authentication (`deviceSignature`, 9.1.3.6) | verified when the caller supplies the `SessionTranscript`; `holder_binding` passes only if the issuer signature over the device key also verified |
| mdoc MAC authentication (`deviceMac`, 9.1.3.5) | not supported (`DEVICE_MAC_NOT_SUPPORTED`): needs the reader's ephemeral private key |
| Device key `alg` and `key_ops` (COSE_Key) | enforced: a key restricted to another algorithm or without `verify` fails (`KEY_ALGORITHM_MISMATCH`) |
| Device-signed data elements, `keyAuthorizations` | not reported, not enforced |
| Device engagement, session encryption, BLE/NFC retrieval | not implemented |
| MSO `status` (ISO/IEC 18013-5 second edition) | `status_list` is evaluated by `verify` (see credential status); `identifier_list` is not (`STATUS_METHOD_UNSUPPORTED`) |
| Indefinite-length CBOR | rejected |
| ISO/IEC 18013-7, ISO/IEC 23220 profiles | not implemented |

Note: ISO/IEC 18013-5 is not freely available. The mdoc fixtures were
written from the structures in the standard and have not been checked
against another implementation. One mdoc presentation of an independent
wallet is recorded in `test-vectors/interop/`: its issuer signature,
digests, session transcript and device signature verify.

## W3C Verifiable Credentials

| Feature | Status |
|---|---|
| VC 1.1 JWT encoding: `vc` claim, `iss`, `nbf`, `exp` | supported (`jwt_vc_json`); `typ` must be `JWT` or absent |
| VC 1.1 JWT `sub` and `jti` mapping to `credentialSubject.id` and `id` | not applied and not cross-checked |
| VP 1.1 JWT encoding: `vp` claim, embedded JWT credentials | supported (`jwt_vp_json`); each credential inspected; `iss` must equal `holder` when both are present (`HOLDER_MISMATCH`); `nonce` and `aud` checked against a `PresentationContext` |
| VC 2.0 with JOSE: `typ: vc+jwt`, payload is the credential | supported |
| VP 2.0 with JOSE: `typ: vp+jwt`, `EnvelopedVerifiableCredential` | supported |
| `iss` must equal the credential issuer | enforced (`ISSUER_MISMATCH`) |
| Issuer key from `did:key` (Ed25519), `did:jwk`, or caller | supported |
| `did:web` and other network DID methods | not implemented (network) |
| Data Integrity `DataIntegrityProof` with `eddsa-jcs-2022` | supported (`ldp_vc`, `ldp_vp`) |
| Integers beyond 2^53 in a JCS-signed document | refused (`MALFORMED_PROOF`): JCS would sign a rounded value. Use strings for large identifiers |
| `proofPurpose`: `assertionMethod` (credential), `authentication` (presentation) | enforced |
| `eddsa-rdfc-2022`, `ecdsa-rdfc-2019`, `ecdsa-jcs-2019`, `ecdsa-sd-2023`, `bbs-2023`, `Ed25519Signature2020`, `JsonWebSignature2020` | `UNSUPPORTED_CRYPTOSUITE` / `UNSUPPORTED_PROOF_TYPE` |
| Proof sets and chains | `UNSUPPORTED_MULTIPLE_PROOFS` |
| Presentation `challenge`, `domain`, `created` | checked against a caller-supplied `PresentationContext`; `unknown` without one |
| Credential without proof | `rejected`, `SIGNATURE_MISSING`, claims listed as `failed` |
| JSON-LD processing, `@context` validation, `credentialSchema` validation | not implemented |
| `credentialStatus` (Bitstring Status List and others) | reference detected, not retrieved |
| VC secured with COSE (`vc+cose`), `vc+sd-jwt` (W3C) | not implemented |

## Input handling

| Input | Result |
|---|---|
| `http://` and `https://` URLs | `unsupported / INPUT_IS_URL`; never fetched |
| `openid4vp:`, `openid-vc:`, `haip:`, `eudi-openid4vp:`, `mdoc-openid4vp:`, `mdoc:` | `unsupported / INPUT_IS_PRESENTATION_REQUEST` |
| Compact JWE (five parts) | `unsupported / INPUT_IS_ENCRYPTED` |
| A JWT that is not a credential | `unsupported / JWT_NOT_A_CREDENTIAL` |

QR decoding is a host concern: pass the decoded text or bytes to `inspect`.

## Not in this release


DC API, ISO 18013-5 proximity and 18013-7 online
presentation, external trust lists (trust packs are vchecklib's own format),
certificate revocation, OpenID Federation, Open Badges 3.0
specifics, ZKP-based formats. See [roadmap status](../roadmap-status.md).

## X.509 (RFC 5280), for `x5c` and `x5chain`

Performed only when the caller supplies trust anchors. A chain that reaches
none of them is then `unknown / CERTIFICATE_NOT_ANCHORED`.

| Item | Status |
|---|---|
| Path from the leaf (first) to the first certificate that is a trust anchor or was issued by one; issuer / subject name chaining by byte comparison of the encoded names | supported. Certificates after the end of the path are ignored |
| Several anchors with the same name and key (a renewed root) | any anchor that yields a valid path is enough |
| Signatures: ECDSA P-256 with SHA-256, ECDSA P-384 with SHA-384, Ed25519, RSA PKCS #1 v1.5 with SHA-256 | supported; others give `CERTIFICATE_CHAIN_UNSUPPORTED` |
| Validity period of every certificate on the path, with clock skew | supported |
| `basicConstraints` (CA, `pathLenConstraint`, not counting self-issued certificates), `keyUsage` `keyCertSign` | enforced for every issuing certificate, the anchor included |
| `keyUsage` of the signing certificate | when present it must include `digitalSignature` (`CERTIFICATE_CHAIN_INVALID`). `extKeyUsage` is not evaluated |
| A trust anchor that is the signer certificate itself (pinning) | supported |
| Other critical extensions | `extKeyUsage` and alternative names are tolerated without being evaluated; any other critical extension, on the path or on the anchor, gives `CERTIFICATE_CHAIN_UNSUPPORTED` |
| Revocation (CRL, OCSP), name constraints, certificate policies | not performed |
| ISO 18013-5 Annex B certificate profiles (IACA, document signer) | not enforced |
| Binding of the certificate to the `iss` of an SD-JWT VC (SAN) | not checked |

## Credential status (`verify` only)

| Specification | Revision | Status |
|---|---|---|
| IETF Token Status List | draft-ietf-oauth-status-list-22 (not yet an RFC) | implemented, token in JWT and in CWT form |
| W3C Bitstring Status List | v1.0 Recommendation (2025-05-15) | implemented for one-bit entries |

| Feature | Status |
|---|---|
| `status.status_list` reference (`idx`, `uri`) in SD-JWT VC, in JWT-secured W3C credentials and in the MSO of an mdoc | implemented; the `uri` must start with `https://` and is not otherwise checked against RFC 3986. A JWT credential that also has `credentialStatus` is `STATUS_METHOD_UNSUPPORTED` |
| More than 8 status entries in one credential | not evaluated (`STATUS_METHOD_UNSUPPORTED`) |
| Status List Token as JWT: `typ: statuslist+jwt`, `sub` equals `uri`, `iat`, `exp`, `nbf`, `ttl` | implemented; the signature must verify with a key registered for the issuer, a key under a certificate registered for it, or the key of the DID it is registered as. A token that names an audience (`aud`) is `STATUS_LIST_INVALID` |
| Status List Token as CWT: tagged COSE_Sign1, `typ` (16) `application/statuslist+cwt`, claims 2, 6, 4, 5, 65534 and 65533 | implemented, with the `mdoc` feature; same signature rule, by `x5chain`, which must be in the protected header, or by a registered key (`kid`, a byte string). `typ` is the media type or the CoAP Content-Format 279. COSE_Mac0 is `STATUS_LIST_SIGNATURE_UNVERIFIED`; the CWT tag (61) around the message, a `typ` outside the protected header, dates with fractions and an audience (claim 3) are `STATUS_LIST_INVALID` |
| Form of the token and form of the credential | independent: either form is read for either credential, told apart by the first byte (a CBOR tag or not) |
| `bits` 1, 2, 4, 8; ZLIB-compressed `lst`; values VALID, INVALID, SUSPENDED | implemented; other values are `STATUS_VALUE_UNSUPPORTED` |
| `aggregation_uri`, issuer-distributed historical lists | not implemented |
| `BitstringStatusListEntry` with `statusPurpose` `revocation` or `suspension` | implemented; `refresh` and `message` are ignored |
| `BitstringStatusListCredential` secured as VC-JOSE or Data Integrity (`eddsa-jcs-2022`), `encodedList` (multibase `u`, GZIP), minimum 131,072 entries, purpose match, `validUntil`, `ttl` | implemented; the list must be issued by the credential's issuer and be a W3C credential. `aud` of a list secured as a JWT is not checked |
| `statusSize` greater than 1, `statusMessage` | not implemented (`STATUS_METHOD_UNSUPPORTED`) |
| Check that the list credential `id` equals `statusListCredential` | not implemented |
| mdoc: `certificate` in `status_list`, `identifier_list` | the certificate is ignored (the list must be signed as any other: with a key registered for the issuer or under a certificate registered for it); an identifier list is not evaluated (`STATUS_METHOD_UNSUPPORTED`) |
| X.509 certificate revocation (CRL, OCSP) | not implemented |
| Fetching | by the host only; `https` URLs only |

Because Token Status List is still a draft, the pinned revision is part of
the behaviour: a later draft that changes the token format will need a
deliberate update.

## OpenID4VP 1.0 and DCQL

Verifier side only. Details in [OpenID4VP](../reference/openid4vp.md).

| Feature | Status |
|---|---|
| Authorization request parameters (`response_type=vp_token`, `nonce`, `state`, `dcql_query`, `client_metadata.vp_formats_supported`) | implemented |
| Request by value as a URL (unsigned); by reference with `request_uri` | implemented |
| Signed request objects (JAR): `ES256`, `typ` `oauth-authz-req+jwt`, `x5c`, `aud` `https://self-issued.me/v2`; `request_uri_method=post`, `wallet_nonce`, `client_metadata` (without `jwks`) in the authorization request URL when it offers POST (5.1) | implemented for ECDSA P-256 keys; `wallet_metadata` is not read |
| Client Identifier Prefix `redirect_uri` | implemented (identifier must equal the response URI) |
| Client Identifier Prefix `x509_hash` | implemented: computed from the signer's leaf certificate, or checked against it |
| Client Identifier Prefix `x509_san_dns` | implemented: the name must be a `dNSName` of the signer's leaf certificate and the host of the response URI |
| Other prefixes (`decentralized_identifier`, `verifier_attestation`, `openid_federation`) | not implemented: accepted as the `client_id` string and signed with `x5c`, which is not what they require |
| Response mode `direct_post` | implemented |
| Response mode `direct_post.jwt` (encrypted) | implemented and the default: JWE compact, `ECDH-ES` (direct key agreement, Concat KDF with `apu`/`apv`) on P-256, `A128GCM` and `A256GCM`; a key per request in `client_metadata.jwks`; unencrypted error responses accepted (8.3.1) |
| Other JWE algorithms (`ECDH-ES+A*KW`, RSA, `A*CBC-HS*`, X25519), `zip`, JSON serialization, signed-then-encrypted responses (JARM) | not implemented: `RESPONSE_DECRYPTION_FAILED` |
| Response modes `fragment`, `query`; Digital Credentials API | not implemented |
| `vp_token` as an object of arrays; `state`; error responses | implemented |
| DCQL `credentials`, `claims`, `claim_sets`, `credential_sets`, `values`, `multiple` | implemented, in requests and in checking the response |
| DCQL `require_cryptographic_holder_binding` | implemented: enforced on the response in addition to the policy; `state` is required when it is `false` |
| DCQL claims path pointer (7.1.1), duplicate claim paths (6.1) | implemented; SD-JWT VC claims the verifier evaluates itself (`iss`, `exp`, `vct`, ...) cannot be requested |
| `vp_formats_supported` algorithm identifiers | fully specified (`ES256`, `ES384`, `Ed25519`; COSE -7, -9, -35, -51, -8, -19), limited to the formats this build verifies |
| DCQL `trusted_authorities` | type `aki`: written into the default query from the trust store's certificates where every issuer can be named, and checked against the validated certificate path of each presentation (`DCQL_TRUSTED_AUTHORITY_NOT_MATCHED`); `etsi_tl`, `openid_federation`: passed through, not evaluated |
| `dc+sd-jwt`: Key Binding JWT `nonce`, `aud` = Client Identifier, `iat` | implemented |
| `mso_mdoc`: `OpenID4VPHandover` SessionTranscript (B.2.6.1), with the encryption key thumbprint or `null` | implemented |
| `mso_mdoc`: presentation is a base64url `DeviceResponse` with status 0 (B.2.5) | implemented; other encodings and bare documents are rejected |
| `mso_mdoc`: DC API handover | not implemented |
| `jwt_vc_json`, `ldp_vc` in a response | not evaluated (`DCQL_FORMAT_UNSUPPORTED`) |
| `transaction_data`, verifier attestations, SIOPv2 `id_token` | not implemented |

### HAIP 1.0 (verifier, redirect-based flow)

| Requirement | Status |
|---|---|
| Response type `vp_token`, DCQL | implemented |
| `x509_hash` client identifier; signed request (JAR) passed with `request_uri`; `ES256`; no trust anchor in `x5c`; leaf not self-signed | implemented (refused when subject equals issuer); leaving the trust anchor out of the chain is the caller's task |
| `direct_post.jwt`; `ECDH-ES` with P-256; `A128GCM` and `A256GCM` both supported and listed; an ephemeral encryption key per request in `client_metadata` | implemented |
| `dc+sd-jwt` and `mso_mdoc` presentations | implemented |
| `haip-vp://` custom scheme | any endpoint string can start the request URL |
| `redirect_uri` returned from the response endpoint (same-device flow) | the host's task |
| `trusted_authorities` of type `aki` | implemented in the default query and in checking the response; a HAIP requirement on wallets, used here so that a wallet offers only credentials of trusted issuers |
| Digital Credentials API | not implemented |
| Tested against a HAIP wallet or a conformance suite | one development wallet that checks requests against HAIP 1.0 and reports rather than refuses (`test-vectors/interop/`); **no** wallet that enforces it, **no** conformance suite |
| HAIP 1.0 | signed requests and encrypted responses are implemented; conformance is **not claimed**: see the HAIP table above for what is missing and untested |
| Tested with wallet implementations | one: EUDI Dev Wallet v3.15.1, seven recorded responses (`test-vectors/interop/`) |
