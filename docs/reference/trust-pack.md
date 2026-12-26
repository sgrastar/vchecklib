# Trust packs

A trust pack tells `verify` which issuers to trust, for which kinds of
credential, and how their claims map to the attributes a policy reads. It is
declarative data: a pack contains no code and cannot change how verification
works.

`inspect` never reads a trust pack.

## Signed packs

A signed pack is a compact JWS:

- header `typ` is `vchecklib-trust-pack+jwt`;
- `alg` is one of the supported signature algorithms (`none` is refused);
- the payload is the JSON object described below.

The pack is verified with **pack keys you supply**: public JWKs of the
signers you accept, delivered through a channel you already trust (bundled
with the application, for example). A key that arrives next to the pack
proves nothing, and nothing inside a pack can make the pack trusted.

| Rule | Behaviour |
|---|---|
| Signature does not verify with a pack key | the pack is not loaded (`SignatureInvalid`) |
| `schemaVersion` is not `1` | not loaded (`UnsupportedSchema`) |
| `version` below the minimum you pass | not loaded (`Rollback`) |
| `expiresAt` missing | not loaded: a signed pack must expire |
| Verification time outside `issuedAt` .. `expiresAt` | the pack loads, but `verify` ignores it; with no other pack the result is `issuer_trust: unknown / TRUST_PACK_EXPIRED` |

**Rollback.** vchecklib stores nothing. Persist the `version` of the last
pack you loaded and pass it as the minimum version on the next load;
otherwise an attacker who can replace the file can replay an older pack that
still trusts a withdrawn issuer.

A pack that fails to load is an error at configuration time. It is never
turned into a verifier that silently trusts fewer issuers.

## Local trust data

`TrustStore::from_local_json` (Swift: `TrustPack.local(json:)`, CLI:
`--local-trust`) loads the same JSON without a signature, for issuers an
administrator registered by hand. `expiresAt` is then optional. Nothing
vouches for this data but the application that supplies it.

When several packs are loaded, a pack replaces another with the same
`packId` only if its `version` is not lower.

## Payload

```json
{
  "schemaVersion": 1,
  "packId": "example-students",
  "version": 7,
  "issuedAt": "2026-12-01T00:00:00Z",
  "expiresAt": "2027-06-30T00:00:00Z",
  "source": "https://trust.example.org/packs/example-students",
  "profiles": [
    {
      "id": "student.sd-jwt",
      "attributes": {
        "studentEligibility": { "claim": "student_eligibility", "equals": true },
        "institution": { "claim": "institution" },
        "fullName": { "claim": "full_name" },
        "validUntil": { "claim": "enrolled_until" }
      }
    }
  ],
  "issuers": [
    {
      "id": "example-university",
      "credentialIssuer": "https://issuer.example.edu",
      "displayName": "Example University",
      "source": "https://www.example.edu/credentials/keys",
      "keys": [ { "kty": "EC", "crv": "P-256", "x": "...", "y": "...", "kid": "issuer-key-1" } ],
      "certificates": [ "MIIB...base64 DER..." ],
      "credentials": [
        { "format": "dc+sd-jwt", "type": "https://credentials.example.edu/student_id",
          "profile": "student.sd-jwt", "status": "optional" }
      ]
    }
  ]
}
```

### Pack

| Member | Required | Meaning |
|---|---|---|
| `schemaVersion` | yes | `1` |
| `packId` | yes | Stable identifier of this series of packs |
| `version` | yes | Non-negative integer that only ever grows |
| `issuedAt`, `expiresAt` | yes (`expiresAt` optional for local data) | RFC 3339 times |
| `source` | no | Where the pack comes from; informational |
| `profiles` | no | Attribute mappings, referenced by issuers |
| `issuers` | no | Trusted issuers |

### Issuer

| Member | Required | Meaning |
|---|---|---|
| `id` | yes | Identifier of the registration, unique in the pack. `student.institution` policies name it |
| `credentialIssuer` | with `keys` | The identifier credentials state as their issuer (`iss`, `issuer`) |
| `displayName` | yes | Name reported as `issuer.displayName` with `nameSource: trusted_registry` |
| `source` | no | Where the key material was obtained; informational |
| `keys` | one of these | Public JWKs. Each is offered only to credentials whose issuer is exactly `credentialIssuer` |
| `certificates` | one of these | Base64 DER certificates: roots of `x5c` / `x5chain` chains, or a signer certificate pinned as it is |
| (neither) | | Allowed only when `credentialIssuer` is a `did:key` or `did:jwk`: the DID is the key |
| `credentials` | yes, non-empty | What the issuer is trusted to issue |

A credential is attributed to a registration when its issuer signature
verifies with one of the registration's keys, with a certificate chain that
ends at one of its certificates, or from its registered DID. A certificate
chain that is valid under a registered root still counts for nothing if the
credential names an issuer other than that registration's `credentialIssuer`.
mdoc credentials state no issuer identifier and are attributed by certificate
alone.

An issuer registered by `certificates` alone can also be named to a wallet:
the OpenID4VP request then carries the key identifiers of those certificates
as `trusted_authorities` (see [OpenID4VP](openid4vp.md#naming-the-issuers-authorities)).
For that, a CA certificate needs a subjectKeyIdentifier and a pinned signer
certificate an authorityKeyIdentifier, as certificates made to RFC 5280 have.

Several registrations may list the same certificate, for example a root
shared by several institutions. The credential is then attributed to the
registration whose `credentialIssuer` it names. For an mdoc, which names
none, register a certificate that is specific to the issuer (its document
signer or issuing CA): with a shared root, the first registration that is
registered for the document type is taken, and `student.institution` cannot
tell the institutions apart.

### Credential rule

| Member | Required | Meaning |
|---|---|---|
| `format` | yes | Report `format`: `dc+sd-jwt`, `mso_mdoc`, `jwt_vc_json`, `vc+jwt`, `ldp_vc` |
| `type` | yes | `vct`, mdoc `docType`, or one W3C `type` value. Do not register `VerifiableCredential`: every W3C credential has it |
| `profile` | no | Profile used to read attributes. Without one, student policies report `PROFILE_NOT_AVAILABLE` |
| `status` | no | `required`: a credential of this type without a status reference is rejected (`STATUS_REQUIRED_MISSING`). Default `optional` |

A credential from a registered issuer whose format and type match no rule is
rejected with `ISSUER_NOT_AUTHORIZED_FOR_TYPE`.

### Profile

`attributes` maps an attribute name to a rule.

| Member | Meaning |
|---|---|
| `claim` | Claim identifier as reports list it: `student_eligibility` (SD-JWT VC), `credentialSubject.studentEligibility` (W3C), `<namespace>/<element>` (mdoc) |
| `equals` | The one value that satisfies the attribute |
| `oneOf` | Several accepted values (not together with `equals`) |

Only a claim that was disclosed and is covered by a verified issuer signature
(`integrity: verified`) is read. A claim that is absent is unknown, never
`false`.

Attributes the student policies understand:

| Attribute | Used for |
|---|---|
| `studentEligibility` | Required. Must match `equals` / `oneOf`; without either, must be `true` |
| `validUntil` | End of the student status: RFC 3339 time or full date (inclusive). When the profile has none or it was not disclosed, the credential's own expiry is the basis |
| `fullName`, `portrait` | One of them must be disclosed for `student.person` |
| `institution`, `studentNumber`, others | Reported in `attributes`; not evaluated |
