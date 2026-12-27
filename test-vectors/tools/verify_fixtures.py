"""Fixtures for `verify`: trust packs, status lists and student credentials.

Called by generate_fixtures.py, which passes itself as `g` so that both files
share one set of keys, salts and manifest cases.
"""

import hmac
import base64
import gzip
import json
import zlib

PACK_ID = "example-students"
STATUS_VCT = "https://credentials.example.edu/enrollment"
STAFF_VCT = "https://credentials.example.edu/staff_id"
OTHER_ISSUER = "https://other.example.edu"
TSL_URL = "https://issuer.example.edu/statuslists/1"
BITSTRING_URL = "https://issuer.example.edu/status/bitstring/1"
ASKED = {"nonce": "n-0S6_WzA2Mj", "audience": "https://verifier.example.org"}


def add(g) -> None:
    P, F, U, NA = g.P, g.F, g.U, g.NA
    root = g.ROOT
    for name in ("trust", "status", "verify"):
        (root / name).mkdir(exist_ok=True)
    now = g.ts(g.NOW)

    # ---------------- trust packs ----------------
    pack_key = g.ensure_key("pack-signer-ed25519", "ed25519")
    pack_jwk = {"kty": "OKP", "crv": "Ed25519", "x": g.b64u(g.ed25519_public(pack_key)), "kid": "pack-key-1"}
    (g.KEYS / "pack-signer-jwk.json").write_text(json.dumps(pack_jwk, indent=2) + "\n")
    other_jwk = g.ec_jwk(g.OTHER_EC)
    (g.KEYS / "other-jwk.json").write_text(json.dumps(other_jwk, indent=2) + "\n")

    ns = g.NAMESPACE
    profiles = [
        {"id": "student.sd-jwt", "attributes": {
            "studentEligibility": {"claim": "student_eligibility", "equals": True},
            "institution": {"claim": "institution"},
            "fullName": {"claim": "full_name"},
            "studentNumber": {"claim": "student_number"},
            "validUntil": {"claim": "enrolled_until"},
        }},
        {"id": "student.mdoc", "attributes": {
            "studentEligibility": {"claim": f"{ns}/student_eligibility", "equals": True},
            "institution": {"claim": f"{ns}/institution"},
            "fullName": {"claim": f"{ns}/full_name"},
            "portrait": {"claim": f"{ns}/portrait"},
            "validUntil": {"claim": f"{ns}/valid_until"},
        }},
        {"id": "student.w3c", "attributes": {
            "studentEligibility": {"claim": "credentialSubject.studentEligibility", "oneOf": [True, "enrolled"]},
            "institution": {"claim": "credentialSubject.institution"},
            "fullName": {"claim": "credentialSubject.fullName"},
        }},
    ]
    university = {
        "id": "example-university",
        "credentialIssuer": g.ISSUER,
        "displayName": "Example University (registered)",
        "source": "https://www.example.edu/credentials/keys",
        "keys": [g.ISSUER_JWK],
        "certificates": [base64.b64encode(g.ROOT_CERT).decode()],
        "credentials": [
            {"format": "dc+sd-jwt", "type": g.VCT, "profile": "student.sd-jwt", "status": "optional"},
            {"format": "dc+sd-jwt", "type": STATUS_VCT, "profile": "student.sd-jwt", "status": "required"},
            {"format": "mso_mdoc", "type": g.DOC_TYPE, "profile": "student.mdoc"},
        ],
    }
    did_university = {
        "id": "example-university-did",
        "credentialIssuer": g.ISSUER_DID_KEY,
        "displayName": "Example University (DID)",
        "credentials": [
            {"format": "ldp_vc", "type": "StudentIdCredential", "profile": "student.w3c"},
            {"format": "jwt_vc_json", "type": "StudentIdCredential", "profile": "student.w3c"},
        ],
    }
    jwk_university = {
        "id": "example-university-did-jwk",
        "credentialIssuer": g.ISSUER_DID_JWK,
        "displayName": "Example University (did:jwk)",
        "credentials": [
            {"format": "vc+jwt", "type": "StudentIdCredential", "profile": "student.w3c"},
        ],
    }
    # The same root as example-university, registered for another issuer identifier.
    shared_root = {
        "id": "shared-root-college",
        "credentialIssuer": "https://shared-root.example.edu",
        "displayName": "Shared Root College",
        "certificates": [base64.b64encode(g.ROOT_CERT).decode()],
        "credentials": [{"format": "dc+sd-jwt", "type": g.VCT, "profile": "student.sd-jwt"}],
    }
    other_college = {
        "id": "other-college",
        "credentialIssuer": OTHER_ISSUER,
        "displayName": "Other College",
        "keys": [other_jwk],
        "credentials": [{"format": "dc+sd-jwt", "type": g.VCT, "profile": "student.sd-jwt"}],
    }

    def payload(**overrides) -> dict:
        body = {
            "schemaVersion": 1,
            "packId": PACK_ID,
            "version": 7,
            "issuedAt": "2026-12-01T00:00:00Z",
            "expiresAt": "2027-06-30T00:00:00Z",
            "source": "https://trust.example.org/packs/example-students",
            "profiles": profiles,
            "issuers": [shared_root, university, did_university, jwk_university, other_college],
        }
        body.update(overrides)
        return body

    def sign_pack(body: dict, key=pack_key, typ: str = "vchecklib-trust-pack+jwt") -> str:
        return g.jws({"alg": "EdDSA", "typ": typ, "kid": "pack-key-1"}, g.j(body), key)

    def write(directory: str, name: str, text: str) -> str:
        (root / directory / name).write_text(text + "\n")
        return f"{directory}/{name}"

    pack = write("trust", "students.pack.jwt", sign_pack(payload()))
    expired_pack = write(
        "trust", "students-expired.pack.jwt",
        sign_pack(payload(version=3, issuedAt="2026-01-01T00:00:00Z", expiresAt="2026-06-30T00:00:00Z")),
    )
    local = write("trust", "local-other-college.json", json.dumps(
        {"schemaVersion": 1, "packId": "local", "version": 1, "issuedAt": "2026-06-01T00:00:00Z",
         "profiles": profiles, "issuers": [other_college]}, indent=2, ensure_ascii=False))
    signer = ["keys/pack-signer-jwk.json"]
    good = sign_pack(payload())
    head, body, signature = good.split(".")
    errors = [
        {"id": "pack-tampered-signature", "file": write("trust", "bad-signature.pack.jwt", f"{head}.{body}.{g.flip_last(signature)}"), "keys": signer, "error": "signature_invalid"},
        {"id": "pack-other-signer", "file": pack, "keys": ["keys/other-jwk.json"], "error": "signature_invalid"},
        {"id": "pack-no-signer-keys", "file": pack, "keys": [], "error": "signature_invalid"},
        {"id": "pack-rollback", "file": pack, "keys": signer, "minVersion": 8, "error": "rollback"},
        {"id": "pack-wrong-type", "file": write("trust", "wrong-type.pack.jwt", sign_pack(payload(), typ="JWT")), "keys": signer, "error": "malformed"},
        {"id": "pack-unsigned-alg-none", "file": write("trust", "alg-none.pack.jwt", g.jws({"alg": "none", "typ": "vchecklib-trust-pack+jwt"}, g.j(payload()), None)), "keys": signer, "error": "unsupported_algorithm"},
        {"id": "pack-schema-2", "file": write("trust", "schema-2.pack.jwt", sign_pack(payload(schemaVersion=2))), "keys": signer, "error": "unsupported_schema"},
        {"id": "pack-no-expiry", "file": write("trust", "no-expiry.pack.jwt", sign_pack({k: v for k, v in payload().items() if k != "expiresAt"})), "keys": signer, "error": "invalid"},
        {"id": "pack-private-key", "file": write("trust", "private-key.pack.jwt", sign_pack(payload(issuers=[dict(other_college, keys=[dict(other_jwk, d="AA")])]))), "keys": signer, "error": "invalid"},
        {"id": "pack-not-a-jws", "file": local, "keys": signer, "error": "malformed"},
    ]
    g.PACK_ERRORS.extend(errors)

    trusted = {"trustPacks": [{"file": pack, "keys": signer, "minVersion": 7}]}
    eligibility = {"id": "student.eligibility"}

    def verify(case_id: str, file: str, expect: dict, policy: dict = eligibility, encoding: str = "text", **options) -> None:
        g.again(case_id, file, encoding, expect, operation="verify", policy=policy, **dict(trusted, **options))

    # ---------------- SD-JWT student credentials ----------------
    def sd(name: str, disclose: list[str], kb: bool = True, **kwargs) -> str:
        jwt, d = g.student_sd_jwt(**kwargs)
        text = g.present(jwt, [d[c] for c in disclose])
        return write("verify", name, g.with_kb(text) if kb else text)

    base = {
        "format": [P, "FORMAT_RECOGNIZED"],
        "issuer_signature": [P, "SIGNATURE_VALID"],
        "disclosed_claims_integrity": [P, "DISCLOSURES_VALID"],
        "time_validity": [P, "WITHIN_VALIDITY"],
        "issuer_trust": [P, "ISSUER_TRUSTED"],
        "credential_status": [NA, "STATUS_NOT_PROVIDED"],
        "presentation_binding": [P, "PRESENTATION_BINDING_VALID"],
        "holder_binding": [P, "HOLDER_PROOF_VALID"],
        "profile_match": [P, "QUALIFICATION_MATCH"],
        "human_check": [NA, "HUMAN_CHECK_NOT_REQUESTED"],
    }
    registered = {"issuerId": g.ISSUER, "issuerName": "Example University (registered)", "issuerNameSource": "trusted_registry"}
    accepted = dict(
        registered, verdict="accepted", format="dc+sd-jwt", keySource="caller_supplied", policyId="student.eligibility",
        checks=base, claimIntegrity="verified",
        attributes={"studentEligibility": True, "institution": "Example University", "fullName": "山田 花子"},
    )

    def outcome(verdict: str, **checks) -> dict:
        return {"verdict": verdict, "checks": checks}

    student = sd("student.sdjwt", ["student_eligibility", "full_name"])
    verify("verify-sdjwt-accepted", student, accepted, presentation=ASKED)
    verify(
        "verify-sdjwt-no-session-values", student,
        dict(accepted, verdict="incomplete", checks=dict(base, presentation_binding=[U, "PRESENTATION_CONTEXT_REQUIRED"])),
    )
    verify(
        "verify-sdjwt-wrong-nonce", student,
        outcome("rejected", presentation_binding=[F, "NONCE_MISMATCH"], issuer_trust=[P, "ISSUER_TRUSTED"]),
        presentation=dict(ASKED, nonce="a-nonce-from-another-session"),
    )
    verify(
        "verify-sdjwt-institution", student, dict(accepted, policyId="student.institution"),
        policy={"id": "student.institution", "institution": "example-university"}, presentation=ASKED,
    )
    verify(
        "verify-sdjwt-institution-not-registered", student,
        outcome("rejected", profile_match=[F, "INSTITUTION_MISMATCH"]),
        policy={"id": "student.institution", "institution": "some-other-university"}, presentation=ASKED,
    )
    person = {"id": "student.person"}
    verify(
        "verify-sdjwt-person-needs-human-check", student,
        dict(accepted, verdict="incomplete", policyId="student.person", checks=dict(base, human_check=[U, "HUMAN_CHECK_REQUIRED"])),
        policy=person, presentation=ASKED,
    )
    verify(
        "verify-sdjwt-person-confirmed", student,
        dict(accepted, policyId="student.person", checks=dict(base, human_check=[P, "HUMAN_CHECK_CONFIRMED"])),
        policy=person, presentation=ASKED, humanCheckConfirmed=True,
    )
    # A trust pack that has expired trusts nobody.
    verify(
        "verify-sdjwt-expired-pack", student,
        outcome("incomplete", issuer_signature=[U, "KEY_NOT_AVAILABLE"], issuer_trust=[U, "TRUST_PACK_EXPIRED"], profile_match=[U, "PROFILE_NOT_AVAILABLE"]),
        presentation=ASKED, trustPacks=[{"file": expired_pack, "keys": signer}],
    )
    # Keys given to `inspect` play no part in `verify`.
    verify(
        "verify-sdjwt-known-key-is-not-trust", student,
        dict(outcome("incomplete", issuer_signature=[U, "KEY_NOT_AVAILABLE"], issuer_trust=[U, "ISSUER_NOT_TRUSTED"]), attributes={}),
        presentation=ASKED, knownKeys=g.KNOWN, trustPacks=[], localTrust=[local],
    )

    only_eligibility = sd("student-minimal.sdjwt", ["student_eligibility"])
    verify(
        "verify-sdjwt-minimal-disclosure", only_eligibility,
        dict(accepted, attributes={"studentEligibility": True, "institution": "Example University"}, absentAttributes=["fullName"]),
        presentation=ASKED,
    )
    verify(
        "verify-sdjwt-person-name-not-disclosed", only_eligibility,
        outcome("incomplete", profile_match=[U, "REQUIRED_CLAIM_NOT_DISCLOSED"], human_check=[U, "HUMAN_CHECK_REQUIRED"]),
        policy=person, presentation=ASKED,
    )
    verify(
        "verify-sdjwt-eligibility-not-disclosed", sd("student-name-only.sdjwt", ["full_name"]),
        dict(outcome("incomplete", profile_match=[U, "REQUIRED_CLAIM_NOT_DISCLOSED"], issuer_trust=[P, "ISSUER_TRUSTED"]), absentAttributes=["studentEligibility"]),
        presentation=ASKED,
    )

    static = sd("student-static.sdjwt", ["student_eligibility"], kb=False)
    static_checks = dict(base, presentation_binding=[NA, "NO_PRESENTATION"], holder_binding=[U, "HOLDER_PROOF_NOT_PRESENTED"])
    static_expect = dict(accepted, checks=static_checks, attributes={"studentEligibility": True})
    verify("verify-sdjwt-static-not-allowed", static, dict(static_expect, verdict="incomplete"), presentation=ASKED)
    verify("verify-sdjwt-static-allowed", static, static_expect, policy=dict(eligibility, allowStatic=True))

    not_a_student = {"student_eligibility": False, "full_name": "山田 花子"}
    verify(
        "verify-sdjwt-not-a-student", sd("not-a-student.sdjwt", ["student_eligibility"], sd_claims=not_a_student),
        dict(outcome("rejected", profile_match=[F, "QUALIFICATION_MISMATCH"]), attributes={"studentEligibility": False}),
        presentation=ASKED,
    )
    graduated = {"student_eligibility": True, "enrolled_until": "2026-09-30"}
    verify(
        "verify-sdjwt-enrollment-ended", sd("enrollment-ended.sdjwt", ["student_eligibility", "enrolled_until"], sd_claims=graduated),
        outcome("rejected", profile_match=[F, "QUALIFICATION_EXPIRED"], time_validity=[P, "WITHIN_VALIDITY"]),
        presentation=ASKED,
    )
    enrolled = {"student_eligibility": True, "enrolled_until": "2027-03-31"}
    verify(
        "verify-sdjwt-enrollment-current", sd("enrollment-current.sdjwt", ["student_eligibility", "enrolled_until"], sd_claims=enrolled),
        dict(outcome("accepted", profile_match=[P, "QUALIFICATION_MATCH"]), attributes={"validUntil": "2027-03-31"}),
        presentation=ASKED,
    )
    verify(
        "verify-sdjwt-no-validity-basis", sd("no-expiry.sdjwt", ["student_eligibility"], payload_extra={"exp": None}),
        outcome("incomplete", profile_match=[U, "VALIDITY_BASIS_MISSING"]), presentation=ASKED,
    )
    verify(
        "verify-sdjwt-expired", sd("expired.sdjwt", ["student_eligibility"], payload_extra={"exp": g.ts("2026-09-30T00:00:00Z")}),
        outcome("rejected", time_validity=[F, "EXPIRED"], profile_match=[F, "QUALIFICATION_EXPIRED"]), presentation=ASKED,
    )
    verify(
        "verify-sdjwt-type-not-authorized", sd("staff-id.sdjwt", ["student_eligibility"], payload_extra={"vct": STAFF_VCT}),
        dict(outcome("rejected", issuer_signature=[P, "SIGNATURE_VALID"], issuer_trust=[F, "ISSUER_NOT_AUTHORIZED_FOR_TYPE"], profile_match=[U, "PROFILE_NOT_AVAILABLE"]), attributes={}),
        presentation=ASKED,
    )
    other = dict(sign_with=g.OTHER_EC, header_extra={"kid": None})
    from_other = sd("other-college.sdjwt", ["student_eligibility"], payload_extra={"iss": OTHER_ISSUER}, **other)
    verify(
        "verify-sdjwt-other-college", from_other,
        dict(outcome("accepted", issuer_trust=[P, "ISSUER_TRUSTED"]), issuerName="Other College", issuerNameSource="trusted_registry"),
        presentation=ASKED,
    )
    verify(
        "verify-sdjwt-other-college-local-trust", from_other, outcome("accepted", issuer_trust=[P, "ISSUER_TRUSTED"]),
        presentation=ASKED, trustPacks=[], localTrust=[local],
    )
    verify(
        "verify-sdjwt-institution-mismatch", from_other, outcome("rejected", profile_match=[F, "INSTITUTION_MISMATCH"]),
        policy={"id": "student.institution", "institution": "example-university"}, presentation=ASKED,
    )
    # The key of one registered issuer never verifies a credential that names another.
    verify(
        "verify-sdjwt-key-of-another-issuer",
        sd("impersonation.sdjwt", ["student_eligibility"], **other),
        dict(outcome("rejected", issuer_signature=[F, "SIGNATURE_INVALID"], issuer_trust=[U, "TRUST_REQUIRES_SIGNATURE"]), attributes={}),
        presentation=ASKED,
    )
    verify(
        "verify-sdjwt-unregistered-issuer",
        sd("unregistered-issuer.sdjwt", ["student_eligibility"], payload_extra={"iss": "https://unknown.example"}),
        outcome("incomplete", issuer_signature=[U, "KEY_NOT_AVAILABLE"], issuer_trust=[U, "ISSUER_NOT_TRUSTED"], profile_match=[U, "PROFILE_NOT_AVAILABLE"]),
        presentation=ASKED,
    )
    # A certificate that comes with the credential is not a trusted one.
    self_signed = {"x5c": [base64.b64encode(g.ISSUER_CERT).decode()], "kid": None}
    verify(
        "verify-sdjwt-self-signed-certificate",
        sd("self-signed-certificate.sdjwt", ["student_eligibility"], payload_extra={"iss": "https://unknown.example"}, header_extra=self_signed),
        dict(outcome("incomplete", issuer_signature=[U, "CERTIFICATE_NOT_ANCHORED"], issuer_trust=[U, "ISSUER_NOT_TRUSTED"]), attributes={}, keySource="embedded_certificate"),
        presentation=ASKED,
    )
    # The same certificate chain under the registered root, but for an issuer
    # identifier the trust pack does not tie that root to.
    chained = {"x5c": [base64.b64encode(g.SIGNER_CERT).decode()], "kid": None}
    verify(
        "verify-sdjwt-trusted-root-other-issuer",
        sd("trusted-root-other-issuer.sdjwt", ["student_eligibility"], payload_extra={"iss": "https://unknown.example"}, header_extra=chained),
        dict(outcome("incomplete", issuer_trust=[U, "ISSUER_NOT_TRUSTED"], profile_match=[U, "PROFILE_NOT_AVAILABLE"]), attributes={}),
        presentation=ASKED,
    )
    # Another registration lists the same root first; attribution follows the
    # issuer identifier, not the order of the pack.
    verify(
        "verify-sdjwt-shared-root",
        sd("shared-root.sdjwt", ["student_eligibility"], payload_extra={"iss": "https://shared-root.example.edu"}, header_extra=chained),
        dict(outcome("accepted", issuer_trust=[P, "ISSUER_TRUSTED"]), issuerName="Shared Root College", keySource="trusted_certificate"),
        presentation=ASKED,
    )
    verify(
        "verify-sdjwt-trusted-root",
        sd("trusted-root.sdjwt", ["student_eligibility"], header_extra=dict(chained, kid="another-key")),
        dict(outcome("accepted", issuer_trust=[P, "ISSUER_TRUSTED"]), issuerName="Example University (registered)", keySource="trusted_certificate"),
        presentation=ASKED,
    )
    jwt, d = g.student_sd_jwt()
    forged = g.with_kb(g.present(jwt[:-3] + g.flip_last(jwt[-3:]), [d["student_eligibility"]]))
    verify(
        "verify-sdjwt-forged", write("verify", "forged.sdjwt", forged),
        dict(outcome("rejected", issuer_signature=[F, "SIGNATURE_INVALID"], issuer_trust=[U, "TRUST_REQUIRES_SIGNATURE"]), attributes={}),
        presentation=ASKED,
    )
    verify(
        "verify-no-trust-store", student, outcome("incomplete", issuer_trust=[U, "TRUST_STORE_REQUIRED"]),
        presentation=ASKED, trustPacks=[],
    )

    # ---------------- Token Status List ----------------
    # Two bits per entry: 0 valid, 1 invalid, 2 suspended, 3 application specific.
    statuses = bytes([0b11_10_01_00, 0, 0, 0])

    def status_token(key=g.ISSUER_EC, kid=g.ISSUER_KID, **overrides) -> str:
        claims = {
            "iss": g.ISSUER, "sub": TSL_URL, "iat": now - 3600, "exp": now + 86400, "ttl": 43200,
            "status_list": {"bits": 2, "lst": g.b64u(zlib.compress(statuses, 9))},
        }
        claims.update(overrides)
        return g.jws({"alg": "ES256", "typ": "statuslist+jwt", "kid": kid}, g.j(claims), key)

    token = write("status", "list-1.jwt", status_token())
    fresh = [{"url": TSL_URL, "file": token, "age": 60}]

    def with_status(name: str, status) -> str:
        return sd(name, ["student_eligibility"], payload_extra={"vct": STATUS_VCT, "status": status})

    def reference(idx, uri: str = TSL_URL) -> dict:
        return {"status_list": {"idx": idx, "uri": uri}}

    def status(verdict: str, state: str, code: str, **more) -> dict:
        return dict(outcome(verdict, credential_status=[state, code], issuer_trust=[P, "ISSUER_TRUSTED"]), **more)

    valid = with_status("status-valid.sdjwt", reference(0))
    verify("verify-status-valid", valid, status("accepted", P, "STATUS_VALID", requiredResources=[]), presentation=ASKED, resources=fresh)
    verify(
        "verify-status-list-not-supplied", valid,
        status("incomplete", U, "STATUS_RESOURCE_REQUIRED", requiredResources=[TSL_URL]), presentation=ASKED,
    )
    verify(
        "verify-status-stale", valid, status("incomplete", U, "STATUS_STALE"),
        presentation=ASKED, resources=[{"url": TSL_URL, "file": token, "age": 50000}],
    )
    verify(
        "verify-status-policy-max-age", valid, status("incomplete", U, "STATUS_STALE"),
        policy=dict(eligibility, statusMaxAge=30), presentation=ASKED, resources=fresh,
    )
    verify(
        "verify-status-list-expired", valid, status("incomplete", U, "STATUS_LIST_EXPIRED"), presentation=ASKED,
        resources=[{"url": TSL_URL, "file": write("status", "list-1-expired.jwt", status_token(iat=now - 200000, exp=now - 100000)), "age": 60}],
    )
    verify(
        "verify-status-list-other-signer", valid, status("incomplete", U, "STATUS_LIST_SIGNATURE_UNVERIFIED"), presentation=ASKED,
        resources=[{"url": TSL_URL, "file": write("status", "list-1-other-signer.jwt", status_token(key=g.OTHER_EC)), "age": 60}],
    )
    verify(
        "verify-status-list-for-another-uri", valid, status("incomplete", U, "STATUS_LIST_INVALID"), presentation=ASKED,
        resources=[{"url": TSL_URL, "file": write("status", "list-2.jwt", status_token(sub="https://issuer.example.edu/statuslists/2")), "age": 60}],
    )
    verify(
        "verify-status-list-not-a-token", valid, status("incomplete", U, "STATUS_LIST_INVALID"), presentation=ASKED,
        resources=[{"url": TSL_URL, "file": "fixtures/student-id.sdjwt", "age": 60}],
    )
    verify(
        "verify-status-list-not-yet-valid", valid, status("incomplete", U, "STATUS_LIST_INVALID"), presentation=ASKED,
        resources=[{"url": TSL_URL, "file": write("status", "list-1-not-yet-valid.jwt", status_token(nbf=now + 600)), "age": 60}],
    )
    verify(
        "verify-status-list-for-an-audience", valid, status("incomplete", U, "STATUS_LIST_INVALID"), presentation=ASKED,
        resources=[{"url": TSL_URL, "file": write("status", "list-1-audience.jwt", status_token(aud="https://other-verifier.example")), "age": 60}],
    )
    verify("verify-status-revoked", with_status("status-revoked.sdjwt", reference(1)), status("rejected", F, "STATUS_REVOKED"), presentation=ASKED, resources=fresh)
    verify("verify-status-suspended", with_status("status-suspended.sdjwt", reference(2)), status("rejected", F, "STATUS_SUSPENDED"), presentation=ASKED, resources=fresh)
    verify("verify-status-application-specific", with_status("status-value-3.sdjwt", reference(3)), status("incomplete", U, "STATUS_VALUE_UNSUPPORTED"), presentation=ASKED, resources=fresh)
    verify("verify-status-index-out-of-range", with_status("status-out-of-range.sdjwt", reference(16)), status("rejected", F, "STATUS_INDEX_OUT_OF_RANGE"), presentation=ASKED, resources=fresh)
    verify("verify-status-reference-malformed", with_status("status-malformed.sdjwt", reference("1")), status("rejected", F, "STATUS_REFERENCE_MALFORMED", requiredResources=[]), presentation=ASKED, resources=fresh)
    verify(
        "verify-status-not-https", with_status("status-http.sdjwt", reference(0, "http://issuer.example.edu/statuslists/1")),
        status("incomplete", U, "STATUS_METHOD_UNSUPPORTED", requiredResources=[]), presentation=ASKED,
    )
    verify(
        "verify-status-other-mechanism", with_status("status-other-mechanism.sdjwt", {"oauth_introspection": {"uri": TSL_URL}}),
        status("incomplete", U, "STATUS_METHOD_UNSUPPORTED"), presentation=ASKED,
    )
    verify(
        "verify-status-required-missing", with_status("status-missing.sdjwt", None),
        status("rejected", F, "STATUS_REQUIRED_MISSING"), presentation=ASKED,
    )
    # A revoked credential from an issuer nobody registered: the list is not consulted.
    verify(
        "verify-status-untrusted-issuer",
        sd("status-untrusted-issuer.sdjwt", ["student_eligibility"], payload_extra={"iss": "https://unknown.example", "status": reference(1)}),
        dict(outcome("incomplete", credential_status=[U, "STATUS_REQUIRES_TRUSTED_ISSUER"], issuer_trust=[U, "ISSUER_NOT_TRUSTED"]), requiredResources=[]),
        presentation=ASKED,
    )

    # ---------------- JWT-secured W3C credentials ----------------
    jwt_issuer = {"issuerId": g.ISSUER_DID_JWK, "issuerName": "Example University (did:jwk)", "issuerNameSource": "trusted_registry"}
    jwk_token = write("status", "list-1-did-jwk.jwt", status_token(kid=g.ISSUER_DID_JWK + "#0", iss=g.ISSUER_DID_JWK))
    jwk_list = [{"url": TSL_URL, "file": jwk_token, "age": 60}]

    def jwt(verdict: str, state: str, code: str, fmt: str, **more) -> dict:
        return dict(
            outcome(verdict, issuer_signature=[P, "SIGNATURE_VALID"], issuer_trust=[P, "ISSUER_TRUSTED"], credential_status=[state, code], profile_match=[P, "QUALIFICATION_MATCH"]),
            format=fmt, keySource="did_jwk", **dict(jwt_issuer, **more),
        )

    static_ok = dict(eligibility, allowStatic=True)
    verify("verify-vc20-jwt", write("verify", "vc20.jwt", g.vc20()), jwt("accepted", NA, "STATUS_NOT_PROVIDED", "vc+jwt", attributes={"studentEligibility": True}), policy=static_ok)
    verify(
        "verify-vc11-jwt", write("verify", "vc11.jwt", g.vc11()),
        dict(jwt("accepted", NA, "STATUS_NOT_PROVIDED", "jwt_vc_json"), issuerId=g.ISSUER_DID_KEY, issuerName="Example University (DID)", keySource="did_key"),
        policy=static_ok,
    )
    vc20_valid = write("verify", "vc20-status-valid.jwt", g.vc20(status=reference(0)))
    verify("verify-vc20-jwt-status-valid", vc20_valid, jwt("accepted", P, "STATUS_VALID", "vc+jwt"), policy=static_ok, resources=jwk_list)
    verify("verify-vc20-jwt-status-not-supplied", vc20_valid, jwt("incomplete", U, "STATUS_RESOURCE_REQUIRED", "vc+jwt", requiredResources=[TSL_URL]), policy=static_ok)
    # A list signed by another registered issuer does not speak for this one.
    other_signer = [{"url": TSL_URL, "file": "status/list-1-other-signer.jwt", "age": 60}]
    verify("verify-vc20-jwt-status-list-of-another-issuer", vc20_valid, jwt("incomplete", U, "STATUS_LIST_SIGNATURE_UNVERIFIED", "vc+jwt"), policy=static_ok, resources=other_signer)
    verify(
        "verify-vc20-jwt-status-revoked", write("verify", "vc20-status-revoked.jwt", g.vc20(status=reference(1))),
        jwt("rejected", F, "STATUS_REVOKED", "vc+jwt"), policy=static_ok, resources=jwk_list,
    )
    both = g.vc20(status=reference(0), credentialStatus={"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "4", "statusListCredential": BITSTRING_URL})
    verify(
        "verify-vc20-jwt-two-status-mechanisms", write("verify", "vc20-status-both.jwt", both),
        jwt("incomplete", U, "STATUS_METHOD_UNSUPPORTED", "vc+jwt"), policy=static_ok, resources=jwk_list,
    )

    # ---------------- W3C Data Integrity and Bitstring Status List ----------------
    def di_sign(document: dict) -> dict:
        proof = {
            "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": g.ISSUED,
            "verificationMethod": g.ISSUER_DID_KEY_URL, "proofPurpose": "assertionMethod",
            "@context": document["@context"],
        }
        signature = g.ed25519_sign(g.ISSUER_ED, g.sha256(g.jcs(proof)) + g.sha256(g.jcs(document)))
        return dict(document, proof=dict(proof, proofValue="z" + g.base58(signature)))

    def list_credential(bits: bytearray, purpose="revocation", **overrides) -> str:
        document = {
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": BITSTRING_URL,
            "type": ["VerifiableCredential", "BitstringStatusListCredential"],
            "issuer": g.ISSUER_DID_KEY,
            "validFrom": g.ISSUED,
            "credentialSubject": {
                "id": BITSTRING_URL + "#list", "type": "BitstringStatusList", "statusPurpose": purpose,
                "encodedList": "u" + g.b64u(gzip.compress(bytes(bits), 9, mtime=0)),
            },
        }
        document.update(overrides)
        return json.dumps(di_sign(document), ensure_ascii=False)

    bits = bytearray(16384)  # 131,072 entries, the minimum
    bits[0] |= 0x80 >> 5  # entry 5 is revoked
    bitstring = write("status", "bitstring-1.json", list_credential(bits))
    listed = [{"url": BITSTRING_URL, "file": bitstring, "age": 60}]

    def di_student(name: str, index: str | None, purpose: str = "revocation", **entry) -> str:
        document = g.vc20_document(g.ISSUER_DID_KEY)
        if index is not None:
            document["credentialStatus"] = dict({
                "id": f"{BITSTRING_URL}#{index}", "type": "BitstringStatusListEntry", "statusPurpose": purpose,
                "statusListIndex": index, "statusListCredential": BITSTRING_URL,
            }, **entry)
        return write("verify", name, json.dumps(di_sign(document), ensure_ascii=False))

    allow_static = dict(eligibility, allowStatic=True)
    di_issuer = {"issuerId": g.ISSUER_DID_KEY, "issuerName": "Example University (DID)", "issuerNameSource": "trusted_registry"}
    w3c_attributes = {"studentEligibility": True, "institution": "Example University", "fullName": "山田 花子"}

    def di(verdict: str, state: str, code: str, **more) -> dict:
        return dict(
            outcome(verdict, issuer_signature=[P, "SIGNATURE_VALID"], issuer_trust=[P, "ISSUER_TRUSTED"], credential_status=[state, code]),
            format="ldp_vc", keySource="did_key", **dict(di_issuer, **more),
        )

    plain = "fixtures/student-id-di.json"
    verify("verify-di-static-allowed", plain, di("accepted", NA, "STATUS_NOT_PROVIDED", attributes=w3c_attributes), policy=allow_static)
    verify("verify-di-static-not-allowed", plain, di("incomplete", NA, "STATUS_NOT_PROVIDED"))
    # The signature verifies from the DID itself, which does not make the DID trusted.
    verify(
        "verify-di-unregistered-did", plain,
        dict(outcome("incomplete", issuer_signature=[P, "SIGNATURE_VALID"], issuer_trust=[U, "ISSUER_NOT_TRUSTED"], profile_match=[U, "PROFILE_NOT_AVAILABLE"]), attributes={}, issuerNameSource="self_asserted"),
        policy=allow_static, trustPacks=[], localTrust=[local],
    )
    unrevoked = di_student("di-status-valid.json", "4")
    verify("verify-bitstring-valid", unrevoked, di("accepted", P, "STATUS_VALID", requiredResources=[]), policy=allow_static, resources=listed)
    verify("verify-bitstring-not-supplied", unrevoked, di("incomplete", U, "STATUS_RESOURCE_REQUIRED", requiredResources=[BITSTRING_URL]), policy=allow_static)
    verify("verify-bitstring-revoked", di_student("di-status-revoked.json", "5"), di("rejected", F, "STATUS_REVOKED"), policy=allow_static, resources=listed)
    verify("verify-bitstring-index-out-of-range", di_student("di-status-out-of-range.json", "131072"), di("rejected", F, "STATUS_INDEX_OUT_OF_RANGE"), policy=allow_static, resources=listed)
    verify("verify-bitstring-index-not-a-string", di_student("di-status-index-number.json", "4", statusListIndex=4), di("rejected", F, "STATUS_REFERENCE_MALFORMED"), policy=allow_static, resources=listed)
    verify("verify-bitstring-multi-bit", di_student("di-status-size-2.json", "4", statusSize=2), di("incomplete", U, "STATUS_METHOD_UNSUPPORTED"), policy=allow_static, resources=listed)
    verify("verify-bitstring-purpose-mismatch", di_student("di-status-suspension.json", "5", purpose="suspension"), di("incomplete", U, "STATUS_LIST_INVALID"), policy=allow_static, resources=listed)
    suspended = [{"url": BITSTRING_URL, "file": write("status", "bitstring-suspension.json", list_credential(bits, purpose=["revocation", "suspension"])), "age": 60}]
    verify("verify-bitstring-suspended", "verify/di-status-suspension.json", di("rejected", F, "STATUS_SUSPENDED"), policy=allow_static, resources=suspended)
    short = [{"url": BITSTRING_URL, "file": write("status", "bitstring-short.json", list_credential(bytearray(1024))), "age": 60}]
    verify("verify-bitstring-list-too-short", unrevoked, di("incomplete", U, "STATUS_LIST_INVALID"), policy=allow_static, resources=short)
    tampered = json.loads(list_credential(bits))
    tampered["credentialSubject"]["encodedList"] = "u" + g.b64u(gzip.compress(bytes(16384), 9, mtime=0))
    cleared = [{"url": BITSTRING_URL, "file": write("status", "bitstring-tampered.json", json.dumps(tampered)), "age": 60}]
    verify("verify-bitstring-list-tampered", "verify/di-status-revoked.json", di("incomplete", U, "STATUS_LIST_SIGNATURE_UNVERIFIED"), policy=allow_static, resources=cleared)
    ended = [{"url": BITSTRING_URL, "file": write("status", "bitstring-expired.json", list_credential(bits, validUntil="2026-10-01T00:00:00Z")), "age": 60}]
    verify("verify-bitstring-list-expired", unrevoked, di("incomplete", U, "STATUS_LIST_EXPIRED"), policy=allow_static, resources=ended)

    # ---------------- mdoc ----------------
    document = g.device_response(g.mdoc_issuer_signed(x5chain=g.SIGNER_CERT), device=g.device_signed())
    mdoc = "verify/student-id-mdoc.cbor"
    (root / mdoc).write_bytes(g.cbor(document))
    session = {"sessionTranscript": "fixtures/session-transcript.cbor"}
    mdoc_expect = dict(
        outcome("accepted", issuer_signature=[P, "SIGNATURE_VALID"], issuer_trust=[P, "ISSUER_TRUSTED"], holder_binding=[P, "HOLDER_PROOF_VALID"], presentation_binding=[P, "PRESENTATION_BINDING_VALID"], profile_match=[P, "QUALIFICATION_MATCH"]),
        format="mso_mdoc", keySource="trusted_certificate", issuerName="Example University (registered)", issuerNameSource="trusted_registry",
        attributes={"studentEligibility": True, "fullName": "山田 花子", "validUntil": "2027-03-31"},
    )
    verify("verify-mdoc-accepted", mdoc, mdoc_expect, encoding="binary", presentation=session)
    verify(
        "verify-mdoc-person", mdoc, dict(mdoc_expect, checks=dict(mdoc_expect["checks"], human_check=[P, "HUMAN_CHECK_CONFIRMED"])),
        policy=person, encoding="binary", presentation=session, humanCheckConfirmed=True,
    )
    verify(
        "verify-mdoc-no-session", mdoc, outcome("incomplete", issuer_trust=[P, "ISSUER_TRUSTED"], presentation_binding=[U, "PRESENTATION_CONTEXT_REQUIRED"]),
        encoding="binary",
    )
    verify(
        "verify-mdoc-self-signed-certificate", "fixtures/student-id-device-auth.cbor",
        dict(outcome("incomplete", issuer_signature=[U, "CERTIFICATE_NOT_ANCHORED"], issuer_trust=[U, "ISSUER_NOT_TRUSTED"]), attributes={}),
        encoding="binary", presentation=session,
    )

    # ---------------- mdoc with a status reference; Status List Tokens in CWT form ----------------
    def status_cwt(key=g.ISSUER_EC, chain=g.SIGNER_CERT, kid=None, typ="application/statuslist+cwt", mac: bool = False, typ_unprotected: bool = False, chain_unprotected: bool = False, **claims) -> bytes:
        """Token Status List section 5.2: a tagged COSE_Sign1 over a CWT claims set.
        `mac`: a COSE_Mac0 with HMAC 256/256 instead (RFC 9052 section 6.2)."""
        header = {1: 5 if mac else -7}
        if not typ_unprotected:
            header[16] = typ
        if chain is not None and not chain_unprotected and not mac:
            header[33] = chain
        protected = g.cbor(header)
        body = {2: TSL_URL, 6: now - 3600, 4: now + 86400, 65534: 43200, 65533: {"bits": 2, "lst": zlib.compress(statuses, 9)}}
        body.update({int(label): value for label, value in claims.items()})
        payload = g.cbor(body)
        unprotected = {4: kid} if kid is not None else {}
        if typ_unprotected:
            unprotected[16] = typ
        if chain_unprotected:
            unprotected[33] = chain
        if mac:
            tag = hmac.new(b"a key the issuer shares with someone", g.cbor(["MAC0", protected, b"", payload]), "sha256").digest()
            return g.cbor(g.Tag(17, [protected, unprotected, payload, tag]))
        signature = g.es256_sign(key, g.cbor(["Signature1", protected, b"", payload]))
        return g.cbor(g.Tag(18, [protected, unprotected, payload, signature]))

    def cwt_list(name: str, token: bytes) -> list:
        (root / "status" / name).write_bytes(token)
        return [{"url": TSL_URL, "file": f"status/{name}", "age": 60}]

    def mdoc_with(name: str, mso_status) -> str:
        signed = g.mdoc_issuer_signed(x5chain=g.SIGNER_CERT, status=mso_status)
        (root / "verify" / name).write_bytes(g.cbor(g.device_response(signed, device=g.device_signed())))
        return f"verify/{name}"

    def mdoc_status(verdict: str, state: str, code: str, **more) -> dict:
        checks = dict(mdoc_expect["checks"], credential_status=[state, code])
        return dict(mdoc_expect, verdict=verdict, checks=checks, **more)

    def mdoc_case(case_id: str, file: str, expect: dict, resources: list | None = None) -> None:
        verify(case_id, file, expect, encoding="binary", presentation=session, **({"resources": resources} if resources else {}))

    in_cwt = cwt_list("list-1.cwt", status_cwt())
    mdoc_valid = mdoc_with("mdoc-status-valid.cbor", reference(0))
    mdoc_case("verify-mdoc-status-valid", mdoc_valid, mdoc_status("accepted", P, "STATUS_VALID", requiredResources=[]), in_cwt)
    mdoc_case("verify-mdoc-status-list-not-supplied", mdoc_valid, mdoc_status("incomplete", U, "STATUS_RESOURCE_REQUIRED", requiredResources=[TSL_URL]))
    # The form of the list does not follow from the form of the credential.
    mdoc_case("verify-mdoc-status-jwt-list", mdoc_valid, mdoc_status("accepted", P, "STATUS_VALID"), fresh)
    mdoc_case("verify-mdoc-status-revoked", mdoc_with("mdoc-status-revoked.cbor", reference(1)), mdoc_status("rejected", F, "STATUS_REVOKED"), in_cwt)
    mdoc_case("verify-mdoc-status-suspended", mdoc_with("mdoc-status-suspended.cbor", reference(2)), mdoc_status("rejected", F, "STATUS_SUSPENDED"), in_cwt)
    mdoc_case("verify-mdoc-status-index-out-of-range", mdoc_with("mdoc-status-out-of-range.cbor", reference(16)), mdoc_status("rejected", F, "STATUS_INDEX_OUT_OF_RANGE"), in_cwt)
    mdoc_case(
        "verify-mdoc-status-reference-malformed", mdoc_with("mdoc-status-malformed.cbor", reference("1")),
        mdoc_status("rejected", F, "STATUS_REFERENCE_MALFORMED", requiredResources=[]), in_cwt,
    )
    mdoc_case(
        "verify-mdoc-status-other-mechanism", mdoc_with("mdoc-status-other-mechanism.cbor", {"identifier_list": {"id": b"\x01", "uri": TSL_URL}}),
        mdoc_status("incomplete", U, "STATUS_METHOD_UNSUPPORTED", requiredResources=[]), in_cwt,
    )
    mdoc_case(
        "verify-mdoc-status-empty", mdoc_with("mdoc-status-empty.cbor", {}),
        mdoc_status("rejected", F, "STATUS_REFERENCE_MALFORMED", requiredResources=[]), in_cwt,
    )
    # The certificate an issuer may put in the reference does not make a list
    # trusted: a list signed with the key of that certificate, which the trust
    # store does not register, counts for nothing.
    other_cert = g.ensure_certificate(g.OTHER_EC, "other-es256-cert")
    self_signed = cwt_list("list-1-self-signed.cwt", status_cwt(key=g.OTHER_EC, chain=other_cert))
    with_certificate = {"status_list": {"idx": 0, "uri": TSL_URL, "certificate": other_cert}}
    mdoc_certificate = mdoc_with("mdoc-status-certificate.cbor", with_certificate)
    mdoc_case("verify-mdoc-status-list-under-certificate-of-the-reference", mdoc_certificate, mdoc_status("incomplete", U, "STATUS_LIST_SIGNATURE_UNVERIFIED"), self_signed)
    mdoc_case("verify-mdoc-status-reference-with-certificate", mdoc_certificate, mdoc_status("accepted", P, "STATUS_VALID"), in_cwt)

    # An issuer registered by certificate alone, with no identifier and no key:
    # the usual registration of an mdoc issuer.
    by_certificate = write("trust", "local-mdoc-by-certificate.json", json.dumps({
        "schemaVersion": 1, "packId": "local-mdoc-by-certificate", "version": 1, "issuedAt": "2026-06-01T00:00:00Z",
        "profiles": profiles,
        "issuers": [{
            "id": "example-university-mdoc", "displayName": "Example University (registered)",
            "certificates": [base64.b64encode(g.ROOT_CERT).decode()],
            "credentials": [{"format": "mso_mdoc", "type": g.DOC_TYPE, "profile": "student.mdoc"}],
        }],
    }, indent=2, ensure_ascii=False))

    def certificate_only(case_id: str, expect: dict, resources: list) -> None:
        verify(case_id, mdoc_valid, expect, encoding="binary", presentation=session, resources=resources, trustPacks=[], localTrust=[by_certificate])

    # The list verifies through its x5chain and nothing else.
    certificate_only("verify-mdoc-status-list-by-certificate-chain", mdoc_status("accepted", P, "STATUS_VALID"), in_cwt)
    # A key that a DID in the list itself encodes is not a registration.
    other_did = "did:jwk:" + g.b64u(g.j(g.ec_jwk(g.OTHER_EC)))
    did_signed = [{"url": TSL_URL, "file": write("status", "list-1-unregistered-did.jwt", status_token(key=g.OTHER_EC, kid=other_did + "#0", iss=other_did)), "age": 60}]
    certificate_only("verify-mdoc-status-list-signed-by-unregistered-did", mdoc_status("incomplete", U, "STATUS_LIST_SIGNATURE_UNVERIFIED"), did_signed)

    def cwt_case(case_id: str, name: str, token: bytes, code: str) -> None:
        mdoc_case(case_id, mdoc_valid, mdoc_status("incomplete", U, code), cwt_list(name, token))

    cwt_case("verify-status-cwt-other-signer", "list-1-other-signer.cwt", status_cwt(key=g.OTHER_EC), "STATUS_LIST_SIGNATURE_UNVERIFIED")
    mdoc_case("verify-status-cwt-self-signed-certificate", mdoc_valid, mdoc_status("incomplete", U, "STATUS_LIST_SIGNATURE_UNVERIFIED"), self_signed)
    cwt_case("verify-status-cwt-mac", "list-1-mac.cwt", status_cwt(mac=True), "STATUS_LIST_SIGNATURE_UNVERIFIED")
    tampered_cwt = bytearray(status_cwt())
    tampered_cwt[tampered_cwt.index(zlib.compress(statuses, 9)) + 4] ^= 1
    cwt_case("verify-status-cwt-tampered", "list-1-tampered.cwt", bytes(tampered_cwt), "STATUS_LIST_SIGNATURE_UNVERIFIED")
    cwt_case("verify-status-cwt-other-type", "list-1-other-type.cwt", status_cwt(typ="application/cwt"), "STATUS_LIST_INVALID")
    cwt_case("verify-status-cwt-for-another-uri", "list-2.cwt", status_cwt(**{"2": "https://issuer.example.edu/statuslists/2"}), "STATUS_LIST_INVALID")
    cwt_case("verify-status-cwt-dated-in-the-future", "list-1-future.cwt", status_cwt(**{"6": now + 600}), "STATUS_LIST_INVALID")
    cwt_case("verify-status-cwt-lst-as-text", "list-1-lst-text.cwt", status_cwt(**{"65533": {"bits": 2, "lst": g.b64u(zlib.compress(statuses, 9))}}), "STATUS_LIST_INVALID")
    cwt_case("verify-status-cwt-truncated", "list-1-truncated.cwt", status_cwt()[:40], "STATUS_LIST_INVALID")
    cwt_case("verify-status-cwt-type-unprotected", "list-1-type-unprotected.cwt", status_cwt(typ_unprotected=True), "STATUS_LIST_INVALID")
    cwt_case("verify-status-cwt-expiry-as-text", "list-1-expiry-text.cwt", status_cwt(**{"4": "2027-01-01"}), "STATUS_LIST_INVALID")
    cwt_case("verify-status-cwt-time-to-live-zero", "list-1-ttl-zero.cwt", status_cwt(**{"65534": 0}), "STATUS_LIST_INVALID")
    cwt_case("verify-status-cwt-not-yet-valid", "list-1-not-yet-valid.cwt", status_cwt(**{"5": now + 600}), "STATUS_LIST_INVALID")
    cwt_case("verify-status-cwt-for-an-audience", "list-1-audience.cwt", status_cwt(**{"3": "https://other-verifier.example"}), "STATUS_LIST_INVALID")
    cwt_case("verify-status-cwt-kid-as-text", "list-1-kid-text.cwt", status_cwt(kid="issuer-key-1"), "STATUS_LIST_INVALID")
    # A certificate outside the protected header is not covered by the signature.
    cwt_case("verify-status-cwt-certificate-unprotected", "list-1-chain-unprotected.cwt", status_cwt(chain_unprotected=True), "STATUS_LIST_INVALID")
    # The type as the CoAP Content-Format registered for application/statuslist+cwt.
    mdoc_case("verify-status-cwt-type-as-content-format", mdoc_valid, mdoc_status("accepted", P, "STATUS_VALID"), cwt_list("list-1-content-format.cwt", status_cwt(typ=279)))
    cwt_case("verify-status-cwt-other-content-format", "list-1-other-content-format.cwt", status_cwt(typ=61), "STATUS_LIST_INVALID")
    # A kid that is not text names no registered key; the certificate still answers.
    mdoc_case("verify-status-cwt-kid-not-text", mdoc_valid, mdoc_status("accepted", P, "STATUS_VALID"), cwt_list("list-1-kid-binary.cwt", status_cwt(kid=b"\xff\x00")))
    # Tag 18 written in two bytes is the same COSE_Sign1.
    long_tag = b"\xd8\x12" + status_cwt()[1:]
    mdoc_case("verify-status-cwt-tag-in-two-bytes", mdoc_valid, mdoc_status("accepted", P, "STATUS_VALID"), cwt_list("list-1-long-tag.cwt", long_tag))
    # The CWT tag (61) around the message is not allowed for a Status List Token.
    cwt_case("verify-status-cwt-in-cwt-tag", "list-1-cwt-tag.cwt", b"\xd8\x3d" + status_cwt(), "STATUS_LIST_INVALID")
    cwt_case("verify-status-cwt-expired", "list-1-expired.cwt", status_cwt(**{"6": now - 200000, "4": now - 100000}), "STATUS_LIST_EXPIRED")
    stale_list = [dict(in_cwt[0], age=50000)]
    mdoc_case("verify-status-cwt-stale", mdoc_valid, mdoc_status("incomplete", U, "STATUS_STALE"), stale_list)
    # An SD-JWT VC whose list comes in CWT form, signed by the registered key the header names.
    by_key = cwt_list("list-1-kid.cwt", status_cwt(chain=None, kid=g.ISSUER_KID.encode()))
    verify("verify-status-valid-cwt-list", valid, status("accepted", P, "STATUS_VALID"), presentation=ASKED, resources=by_key)

    # ---------------- inputs verify does not decide ----------------
    container = {"checks": {"profile_match": [U, "VERIFY_PRESENTATION_UNSUPPORTED"]}, "verdict": "unsupported"}
    verify("verify-vp-container", "fixtures/student-presentation-di.json", container, presentation=ASKED)
    # A presentation in which something already failed is rejected, not merely unsupported.
    verify(
        "verify-vp-container-with-failure", "invalid/jwtvp11-forged-embedded-credential.jwt",
        {"verdict": "rejected", "checks": {"profile_match": [U, "VERIFY_PRESENTATION_UNSUPPORTED"]}}, presentation=ASKED,
    )
    verify("verify-not-a-credential", "invalid/input-plain-text.txt", {"verdict": "unsupported", "checks": {"format": [U, "FORMAT_UNRECOGNIZED"]}})
    verify("verify-url", "invalid/input-https-url.txt", {"verdict": "unsupported", "checks": {"format": [U, "INPUT_IS_URL"]}})
