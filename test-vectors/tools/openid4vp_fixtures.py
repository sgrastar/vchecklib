"""OpenID4VP 1.0 fixtures: transactions, wallet responses and expected reports.

Imported by generate_fixtures.py; `add(g)` gets that module. The responses are
built here independently of the SDK (Key Binding JWT, OpenID4VPHandover).
"""
import base64
import json
import urllib.parse
import zlib

import jwe

from verify_fixtures import STATUS_VCT, TSL_URL

RESPONSE_URI = "https://verifier.example.org/response"
CLIENT_ID = "redirect_uri:" + RESPONSE_URI
NONCE = "n-0S6_WzA2Mj-openid4vp-1"
STATE = "state-7f3a9c2e4b1d8a60"


def add(g) -> None:
    P, F, U, NA = g.P, g.F, g.U, g.NA
    root = g.ROOT
    (root / "openid4vp").mkdir(exist_ok=True)
    now = g.ts(g.NOW)
    ns = g.NAMESPACE

    def write(name: str, text: str) -> str:
        (root / "openid4vp" / name).write_text(text + "\n")
        return f"openid4vp/{name}"

    # ---------------- requests ----------------
    # What the SDK asks for under student.eligibility with trust/students.pack.jwt.
    sd_query = {
        "id": "student_0", "format": "dc+sd-jwt",
        "meta": {"vct_values": [g.VCT, STATUS_VCT]},
        "claims": [
            {"id": "studentEligibility", "path": ["student_eligibility"], "values": [True]},
            {"id": "validUntil", "path": ["enrolled_until"]},
        ],
        "claim_sets": [["studentEligibility"], ["studentEligibility", "validUntil"]],
    }
    mdoc_query = {
        "id": "student_1", "format": "mso_mdoc",
        "meta": {"doctype_value": g.DOC_TYPE},
        "claims": [
            {"id": "studentEligibility", "path": [ns, "student_eligibility"], "values": [True], "intent_to_retain": False},
            {"id": "validUntil", "path": [ns, "valid_until"], "intent_to_retain": False},
        ],
        "claim_sets": [["studentEligibility"], ["studentEligibility", "validUntil"]],
    }
    eligibility_query = {
        "credentials": [sd_query, mdoc_query],
        "credential_sets": [{"options": [["student_0"], ["student_1"]]}],
    }
    write("query-eligibility.json", json.dumps(eligibility_query, indent=2))

    def transaction(name: str, query: dict = eligibility_query, **overrides) -> str:
        body = {
            "version": 1, "clientId": CLIENT_ID, "responseUri": RESPONSE_URI, "nonce": NONCE, "state": STATE,
            "dcqlQuery": query, "createdAt": now - 60, "expiresAt": now + 240, "used": False,
        }
        body.update(overrides)
        return write(name, json.dumps(body, indent=2))

    fresh = transaction("transaction.json")
    used = transaction("transaction-used.json", used=True)
    expired = transaction("transaction-expired.json", createdAt=now - 900, expiresAt=now - 600)
    no_state = transaction("transaction-no-state.json", state=None)
    name_query = {"credentials": [{
        "id": "id_card", "format": "dc+sd-jwt", "meta": {"vct_values": [g.VCT]},
        "claims": [{"path": ["student_eligibility"]}, {"path": ["full_name"]}],
    }]}
    wants_name = transaction("transaction-name.json", query=name_query)
    staff_query = {"credentials": [{"id": "staff", "format": "dc+sd-jwt", "meta": {"vct_values": ["https://credentials.example.edu/staff_id"]}}]}
    wants_staff = transaction("transaction-staff.json", query=staff_query)
    both_query = {"credentials": [sd_query, mdoc_query]}
    wants_both = transaction("transaction-both.json", query=both_query)
    many_query = {"credentials": [dict(sd_query, multiple=True)]}
    wants_many = transaction("transaction-multiple.json", query=many_query)
    # A request that says a holder proof is not needed (a static credential).
    unbound_query = {"credentials": [dict(sd_query, require_cryptographic_holder_binding=False)]}
    unbound = transaction("transaction-unbound.json", query=unbound_query)

    # ---------------- presentations ----------------
    def kb(sd_jwt: str, nonce: str = NONCE, aud: str = CLIENT_ID, age: int = 20, key=g.HOLDER_EC) -> str:
        payload = {"iat": now - age, "aud": aud, "nonce": nonce, "sd_hash": g.b64u(g.sha256(sd_jwt.encode()))}
        return sd_jwt + g.jws({"alg": "ES256", "typ": "kb+jwt"}, g.j(payload), key)

    def sd(disclose: list[str], bind=kb, **kwargs) -> str:
        jwt, d = g.student_sd_jwt(**kwargs)
        text = g.present(jwt, [d[c] for c in disclose])
        return bind(text) if bind else text

    def handover(client_id: str = CLIENT_ID, nonce: str = NONCE, response_uri: str = RESPONSE_URI, key: bytes | None = None) -> bytes:
        # `key`: the thumbprint of the key the response is encrypted to (B.2.6.1).
        info = g.cbor([client_id, nonce, key, response_uri])
        return g.cbor([None, None, ["OpenID4VPHandover", g.sha256(info)]])

    def mdoc_bytes(transcript: bytes | None = None, status: int = 0, bare: bool = False, **kwargs) -> bytes:
        device = g.device_signed(transcript if transcript is not None else handover())
        response = g.device_response(g.mdoc_issuer_signed(x5chain=g.SIGNER_CERT, **kwargs), device=device)
        response["status"] = status
        return g.cbor(response["documents"][0] if bare else response)

    def mdoc(transcript: bytes | None = None, **kwargs) -> str:
        return g.b64u(mdoc_bytes(transcript, **kwargs))

    def form(token, state: str | None = STATE, **more) -> str:
        fields = {}
        if token is not None:
            fields["vp_token"] = json.dumps(token, separators=(",", ":"))
        if state is not None:
            fields["state"] = state
        fields.update(more)
        return urllib.parse.urlencode(fields)

    student = sd(["student_eligibility"])

    # ---------------- cases ----------------
    trusted = {"trustPacks": [{"file": "trust/students.pack.jwt", "keys": ["keys/pack-signer-jwk.json"], "minVersion": 7}]}

    def case(case_id: str, name: str, body: str, expect: dict, tx: str = fresh, policy: dict | None = None, **options) -> None:
        g.again(
            case_id, write(name, body), "text", expect, operation="response", transaction=tx,
            policy=policy or {"id": "student.eligibility"}, **dict(trusted, **options),
        )

    def credential(query_id: str, verdict: str, query: str | None = "DCQL_MATCH", claimIds: list | None = None, **checks) -> dict:
        entry = {"queryId": query_id, "verdict": verdict, "query": query, "checks": checks}
        if claimIds is not None:
            entry["claimIds"] = claimIds
        return entry

    def outcome(verdict: str, code: str, *credentials: dict, used: bool = True, **more) -> dict:
        # The position of each presentation among those for its credential query.
        numbered, seen = [], {}
        for entry in credentials:
            index = seen.get(entry["queryId"], 0)
            seen[entry["queryId"]] = index + 1
            numbered.append(dict(entry, index=index))
        return dict({"verdict": verdict, "code": code, "credentials": numbered, "transactionUsed": used}, **more)

    UNBOUND = "DCQL_HOLDER_BINDING_NOT_VERIFIED"

    ok = dict(
        issuer_signature=[P, "SIGNATURE_VALID"], issuer_trust=[P, "ISSUER_TRUSTED"],
        presentation_binding=[P, "PRESENTATION_BINDING_VALID"], holder_binding=[P, "HOLDER_PROOF_VALID"],
        profile_match=[P, "QUALIFICATION_MATCH"],
    )
    accepted_sd = outcome("accepted", "RESPONSE_SATISFIES_REQUEST", credential("student_0", "accepted", **ok))

    case("response-sdjwt-accepted", "response-sdjwt.txt", form({"student_0": [student]}), accepted_sd)
    case(
        "response-sdjwt-accepted-json", "response-sdjwt.json",
        json.dumps({"vp_token": {"student_0": [student]}, "state": STATE}, indent=2), accepted_sd,
    )
    # A replay: the transaction has already answered a response.
    case(
        "response-replayed", "response-sdjwt.txt", form({"student_0": [student]}),
        outcome("rejected", "TRANSACTION_ALREADY_USED"), tx=used,
    )
    case(
        "response-after-expiry", "response-sdjwt.txt", form({"student_0": [student]}),
        outcome("rejected", "TRANSACTION_EXPIRED"), tx=expired,
    )
    # A response that belongs to another transaction does not use this one up.
    case(
        "response-other-state", "response-other-state.txt", form({"student_0": [student]}, state="state-of-another-session-1"),
        outcome("rejected", "RESPONSE_STATE_MISMATCH", used=False),
    )
    case(
        "response-without-state", "response-without-state.txt", form({"student_0": [student]}, state=None),
        outcome("rejected", "RESPONSE_STATE_MISMATCH", used=False),
    )
    case("response-no-state-expected", "response-without-state.txt", form({"student_0": [student]}, state=None), accepted_sd, tx=no_state)

    # Holder proofs made for another request.
    case(
        "response-kb-other-nonce", "response-kb-other-nonce.txt",
        form({"student_0": [sd(["student_eligibility"], bind=lambda t: kb(t, nonce="n-0S6_WzA2Mj-openid4vp-0"))]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_0", "rejected", query=UNBOUND, presentation_binding=[F, "NONCE_MISMATCH"])),
    )
    # The audience must be the whole client identifier, prefix included.
    case(
        "response-kb-audience-without-prefix", "response-kb-other-audience.txt",
        form({"student_0": [sd(["student_eligibility"], bind=lambda t: kb(t, aud=RESPONSE_URI))]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_0", "rejected", query=UNBOUND, presentation_binding=[F, "AUDIENCE_MISMATCH"])),
    )
    # A holder proof made before the request existed cannot answer it.
    case(
        "response-kb-older-than-request", "response-kb-old.txt",
        form({"student_0": [sd(["student_eligibility"], bind=lambda t: kb(t, age=600))]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_0", "rejected", query=UNBOUND, presentation_binding=[F, "PRESENTATION_PROOF_TIME_INVALID"])),
    )
    case(
        "response-kb-other-key", "response-kb-other-key.txt",
        form({"student_0": [sd(["student_eligibility"], bind=lambda t: kb(t, key=g.OTHER_EC))]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_0", "rejected", query=UNBOUND, holder_binding=[F, "HOLDER_PROOF_INVALID"])),
    )
    # The request required a holder proof (the default): a presentation
    # without one is not an answer, whatever the policy would settle for.
    static = form({"student_0": [sd(["student_eligibility"], bind=None)]})
    not_presented = dict(holder_binding=[U, "HOLDER_PROOF_NOT_PRESENTED"])
    allow_static = {"id": "student.eligibility", "allowStatic": True}
    case(
        "response-without-holder-proof", "response-no-kb.txt", static,
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_0", "incomplete", query=UNBOUND, **not_presented)),
    )
    case(
        "response-without-holder-proof-policy-allows-static", "response-no-kb.txt", static,
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_0", "accepted", query=UNBOUND, **not_presented)),
        policy=allow_static,
    )
    # Only a request that said so, under a policy that allows it, accepts one.
    case(
        "response-static-requested-and-allowed", "response-no-kb.txt", static,
        outcome("accepted", "RESPONSE_SATISFIES_REQUEST", credential("student_0", "accepted", **not_presented)),
        tx=unbound, policy=allow_static,
    )
    case(
        "response-static-requested-policy-requires-proof", "response-no-kb.txt", static,
        outcome("incomplete", "RESPONSE_CREDENTIAL_INCOMPLETE", credential("student_0", "incomplete", **not_presented)),
        tx=unbound,
    )

    # Tampering.
    head, body, rest = student.split(".", 2)
    signature, tail = rest.split("~", 1)
    forged = f"{head}.{body}.{g.flip_last(signature)}~{tail}"
    case(
        "response-forged-credential", "response-forged.txt", form({"student_0": [forged]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_0", "rejected", query=UNBOUND, issuer_signature=[F, "SIGNATURE_INVALID"])),
    )
    case(
        "response-unregistered-issuer", "response-unregistered-issuer.txt",
        form({"student_0": [sd(["student_eligibility"], payload_extra={"iss": "https://unknown.example"})]}),
        outcome("incomplete", "RESPONSE_CREDENTIAL_INCOMPLETE", credential("student_0", "incomplete", query=UNBOUND, issuer_trust=[U, "ISSUER_NOT_TRUSTED"])),
    )

    # The response against the request.
    case(
        "response-claim-not-disclosed", "response-name-only.txt", form({"student_0": [sd(["full_name"])]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_0", "incomplete", query="DCQL_CLAIM_MISSING")),
    )
    case(
        "response-claim-value-not-requested", "response-not-a-student.txt",
        form({"student_0": [sd(["student_eligibility"], sd_claims={"student_eligibility": False, "full_name": "山田 花子"})]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_0", "rejected", query="DCQL_CLAIM_VALUE_MISMATCH", profile_match=[F, "QUALIFICATION_MISMATCH"])),
    )
    case(
        "response-requested-claims", "response-name.txt", form({"id_card": [sd(["student_eligibility", "full_name"])]}),
        outcome("accepted", "RESPONSE_SATISFIES_REQUEST", credential("id_card", "accepted", **ok)), tx=wants_name,
    )
    case(
        "response-requested-claim-missing", "response-sdjwt-id-card.txt", form({"id_card": [student]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("id_card", "accepted", query="DCQL_CLAIM_MISSING")), tx=wants_name,
    )
    case(
        "response-other-credential-type", "response-staff.txt", form({"staff": [student]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("staff", "accepted", query="DCQL_TYPE_MISMATCH")), tx=wants_staff,
    )
    case(
        "response-format-mismatch", "response-sdjwt-as-mdoc.txt", form({"student_1": [student]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_1", "rejected", query="NOT_EVALUATED")),
    )
    case(
        "response-unexpected-credential", "response-unexpected.txt", form({"student_0": [student], "extra": [student]}),
        outcome("rejected", "RESPONSE_UNEXPECTED_CREDENTIAL"),
    )
    case(
        "response-too-many-presentations", "response-two.txt", form({"student_0": [student, student]}),
        outcome("rejected", "RESPONSE_TOO_MANY_PRESENTATIONS"),
    )
    case(
        "response-multiple-allowed", "response-two-different.txt",
        form({"student_0": [student, sd(["student_eligibility", "full_name"])]}),
        outcome("accepted", "RESPONSE_SATISFIES_REQUEST", credential("student_0", "accepted", **ok), credential("student_0", "accepted", **ok)),
        tx=wants_many,
    )
    case("response-empty-token", "response-empty.txt", form({}), outcome("rejected", "RESPONSE_REQUIRED_CREDENTIAL_MISSING"))
    case(
        "response-one-of-two-required", "response-sdjwt.txt", form({"student_0": [student]}),
        outcome("rejected", "RESPONSE_REQUIRED_CREDENTIAL_MISSING", credential("student_0", "accepted", **ok)), tx=wants_both,
    )
    case(
        "response-wallet-error", "response-error.txt", form(None, error="access_denied"),
        outcome("rejected", "RESPONSE_ERROR_RETURNED"),
    )
    case("response-no-token", "response-no-token.txt", form(None), outcome("rejected", "RESPONSE_MALFORMED"))
    case(
        "response-token-not-json", "response-token-not-json.txt", "vp_token=%7Bnot-json&state=" + STATE,
        outcome("rejected", "RESPONSE_MALFORMED", used=False),
    )
    case(
        "response-token-not-an-array", "response-token-string.txt", form({"student_0": student}),
        outcome("rejected", "RESPONSE_MALFORMED"),
    )

    # mdoc: DeviceAuth over the OpenID4VP handover of this transaction.
    mdoc_ok = dict(
        issuer_signature=[P, "SIGNATURE_VALID"], issuer_trust=[P, "ISSUER_TRUSTED"],
        presentation_binding=[P, "PRESENTATION_BINDING_VALID"], holder_binding=[P, "HOLDER_PROOF_VALID"],
        profile_match=[P, "QUALIFICATION_MATCH"],
    )
    # The wallet discloses what the first claim set asks for and nothing else.
    minimal = mdoc(only={"student_eligibility"})
    case(
        "response-mdoc-accepted", "response-mdoc.txt", form({"student_1": [minimal]}),
        outcome("accepted", "RESPONSE_SATISFIES_REQUEST", credential("student_1", "accepted", claimIds=[f"{ns}/student_eligibility"], **mdoc_ok)),
    )
    # A wallet that discloses more is not rejected for it; the report shows what came.
    everything = [f"{ns}/{name}" for name in ["institution", "student_eligibility", "full_name", "valid_until", "portrait"]]
    case(
        "response-mdoc-more-than-requested", "response-mdoc-everything.txt", form({"student_1": [mdoc()]}),
        outcome("accepted", "RESPONSE_SATISFIES_REQUEST", credential("student_1", "accepted", claimIds=everything, **mdoc_ok)),
    )
    # Only a successful DeviceResponse in base64url is an mdoc presentation.
    not_a_response = credential("student_1", "rejected", query="NOT_EVALUATED")
    case(
        "response-mdoc-bare-document", "response-mdoc-document.txt", form({"student_1": [g.b64u(mdoc_bytes(bare=True))]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", not_a_response),
    )
    case(
        "response-mdoc-status-not-ok", "response-mdoc-status.txt", form({"student_1": [mdoc(status=10)]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", not_a_response),
    )
    padded = base64.b64encode(mdoc_bytes(only={"student_eligibility"})).decode()
    assert padded != minimal, "the fixture must differ from base64url"
    case(
        "response-mdoc-standard-base64", "response-mdoc-base64.txt", form({"student_1": [padded]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", not_a_response),
    )
    # One bad presentation decides the response, wherever it stands.
    stranger = sd(["student_eligibility"], payload_extra={"iss": "https://unknown.example"})
    case(
        "response-both-one-forged", "response-both-forged.txt", form({"student_0": [forged], "student_1": [minimal]}),
        outcome(
            "rejected", "RESPONSE_CREDENTIAL_REJECTED",
            credential("student_0", "rejected", query=UNBOUND, issuer_signature=[F, "SIGNATURE_INVALID"]),
            credential("student_1", "accepted", **mdoc_ok),
        ),
        tx=wants_both,
    )
    case(
        "response-both-one-incomplete", "response-both-stranger.txt", form({"student_0": [stranger], "student_1": [minimal]}),
        outcome(
            "incomplete", "RESPONSE_CREDENTIAL_INCOMPLETE",
            credential("student_0", "incomplete", query=UNBOUND, issuer_trust=[U, "ISSUER_NOT_TRUSTED"]),
            credential("student_1", "accepted", **mdoc_ok),
        ),
        tx=wants_both,
    )
    case(
        "response-multiple-second-forged", "response-two-forged.txt", form({"student_0": [student, forged]}),
        outcome(
            "rejected", "RESPONSE_CREDENTIAL_REJECTED",
            credential("student_0", "accepted", **ok),
            credential("student_0", "rejected", query=UNBOUND, issuer_signature=[F, "SIGNATURE_INVALID"]),
        ),
        tx=wants_many,
    )
    case(
        "response-both-accepted", "response-both.txt", form({"student_0": [student], "student_1": [minimal]}),
        outcome("accepted", "RESPONSE_SATISFIES_REQUEST", credential("student_0", "accepted", **ok), credential("student_1", "accepted", **mdoc_ok)),
        tx=wants_both,
    )
    for name, transcript in [
        ("nonce", handover(nonce="n-0S6_WzA2Mj-openid4vp-0")),
        ("client", handover(client_id=RESPONSE_URI)),
        ("response-uri", handover(response_uri="https://attacker.example/response")),
    ]:
        case(
            f"response-mdoc-other-{name}", f"response-mdoc-other-{name}.txt", form({"student_1": [mdoc(transcript)]}),
            outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_1", "rejected", query=UNBOUND, holder_binding=[F, "HOLDER_PROOF_INVALID"])),
        )
    case(
        "response-mdoc-not-base64url", "response-mdoc-garbage.txt", form({"student_1": ["this is not a DeviceResponse"]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_1", "rejected", query="NOT_EVALUATED")),
    )

    # Status: the list is fetched by the host, as for verify.
    with_status = sd(["student_eligibility"], payload_extra={"vct": STATUS_VCT, "status": {"status_list": {"idx": 0, "uri": TSL_URL}}})
    revoked = sd(["student_eligibility"], payload_extra={"vct": STATUS_VCT, "status": {"status_list": {"idx": 1, "uri": TSL_URL}}})
    lists = [{"url": TSL_URL, "file": "status/list-1.jwt", "age": 60}]
    case(
        "response-status-valid", "response-status.txt", form({"student_0": [with_status]}),
        outcome("accepted", "RESPONSE_SATISFIES_REQUEST", credential("student_0", "accepted", credential_status=[P, "STATUS_VALID"]), requiredResources=[]),
        resources=lists,
    )
    case(
        "response-status-list-not-supplied", "response-status.txt", form({"student_0": [with_status]}),
        outcome("incomplete", "RESPONSE_CREDENTIAL_INCOMPLETE", credential("student_0", "incomplete", credential_status=[U, "STATUS_RESOURCE_REQUIRED"]), requiredResources=[TSL_URL]),
    )
    case(
        "response-status-revoked", "response-status-revoked.txt", form({"student_0": [revoked]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_0", "rejected", credential_status=[F, "STATUS_REVOKED"])),
        resources=lists,
    )

    # student.person: a person still has to compare the name with the presenter.
    person = {"id": "student.person"}
    named = form({"id_card": [sd(["student_eligibility", "full_name"])]})
    case(
        "response-person-confirmed", "response-name.txt", named,
        outcome("accepted", "RESPONSE_SATISFIES_REQUEST", credential("id_card", "accepted", human_check=[P, "HUMAN_CHECK_CONFIRMED"])),
        tx=wants_name, policy=person, humanCheckConfirmed=True,
    )
    case(
        "response-person-not-confirmed", "response-name.txt", named,
        outcome("incomplete", "RESPONSE_CREDENTIAL_INCOMPLETE", credential("id_card", "incomplete", human_check=[U, "HUMAN_CHECK_REQUIRED"])),
        tx=wants_name, policy=person,
    )

    # ---------------- encrypted responses and signed requests ----------------
    # The key pair a verifier made for one request. Its private half is in the
    # transaction; the wallet (this script) only uses the public half.
    enc_key = g.ensure_key("response-encryption-es256", "p256")
    enc_jwk = g.ec_jwk(enc_key)
    enc_thumbprint = jwe.thumbprint(enc_jwk)
    enc_kid = g.b64u(enc_thumbprint)
    stored_key = {"kid": enc_kid, "d": g.b64u(jwe.private_scalar(enc_key)), "x": enc_jwk["x"], "y": enc_jwk["y"]}
    wallet_key = g.ensure_key("wallet-ephemeral-es256", "p256")
    wallet_jwk = g.ec_jwk(wallet_key)

    encrypted = transaction("transaction-encrypted.json", responseEncryptionKey=stored_key)
    encrypted_used = transaction("transaction-encrypted-used.json", responseEncryptionKey=stored_key, used=True)

    def sealed(parameters: dict, recipient=enc_key, state: str | None = None, **options) -> str:
        """The POST body of direct_post.jwt: the parameters as an encrypted JWT."""
        options.setdefault("kid", enc_kid)
        token = jwe.encrypt(json.dumps(parameters, separators=(",", ":")).encode(), recipient, wallet_key, wallet_jwk, **options)
        fields = {"response": token}
        if state is not None:
            fields["state"] = state
        return urllib.parse.urlencode(fields)

    inside = {"vp_token": {"student_0": [student]}, "state": STATE}
    case("response-encrypted-sdjwt-accepted", "response-encrypted-sdjwt.txt", sealed(inside), accepted_sd, tx=encrypted)
    # The other content encryption a verifier must support, with the state
    # beside the JWE and with party information in the key derivation.
    case(
        "response-encrypted-a128gcm-state-outside", "response-encrypted-a128gcm.txt",
        sealed({"vp_token": {"student_0": [student]}}, state=STATE, enc="A128GCM", apu=b"wallet", apv=NONCE.encode()),
        accepted_sd, tx=encrypted,
    )
    # A wallet must name the key (8.3). One that does not is still read:
    # a transaction has exactly one key, so nothing is left to guess.
    case("response-encrypted-without-kid", "response-encrypted-no-kid.txt", sealed(inside, kid=None), accepted_sd, tx=encrypted)
    # mdoc: the handover names the key the response is encrypted to.
    bound_to_key = mdoc(handover(key=enc_thumbprint), only={"student_eligibility"})
    case(
        "response-encrypted-mdoc-accepted", "response-encrypted-mdoc.txt",
        sealed({"vp_token": {"student_1": [bound_to_key]}, "state": STATE}),
        outcome("accepted", "RESPONSE_SATISFIES_REQUEST", credential("student_1", "accepted", **mdoc_ok)), tx=encrypted,
    )
    # A device signature made as if the response were not encrypted.
    case(
        "response-encrypted-mdoc-handover-without-key", "response-encrypted-mdoc-no-key.txt",
        sealed({"vp_token": {"student_1": [minimal]}, "state": STATE}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_1", "rejected", query=UNBOUND, holder_binding=[F, "HOLDER_PROOF_INVALID"])),
        tx=encrypted,
    )
    # And the reverse: a handover with a key, in a response that is not encrypted.
    case(
        "response-mdoc-handover-with-key-unencrypted", "response-mdoc-key-handover.txt", form({"student_1": [bound_to_key]}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_1", "rejected", query=UNBOUND, holder_binding=[F, "HOLDER_PROOF_INVALID"])),
    )

    # What cannot be decrypted says nothing about the transaction: it stays unused.
    undecryptable = outcome("rejected", "RESPONSE_DECRYPTION_FAILED", used=False)
    case("response-encrypted-to-another-key", "response-encrypted-other-key.txt", sealed(inside, recipient=g.OTHER_EC), undecryptable, tx=encrypted)
    case(
        "response-encrypted-kid-of-another-key", "response-encrypted-other-kid.txt",
        sealed(inside, kid=g.b64u(jwe.thumbprint(g.ec_jwk(g.OTHER_EC)))), undecryptable, tx=encrypted,
    )
    good = sealed(inside)
    case("response-encrypted-tampered-tag", "response-encrypted-tampered.txt", g.flip_last(good), undecryptable, tx=encrypted)
    # The protected header is authenticated: changing `enc` or adding to it breaks the tag.
    token = urllib.parse.parse_qs(good)["response"][0]
    header, rest = token.split(".", 1)
    relabelled = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
    relabelled["apu"] = g.b64u(b"someone")
    case(
        "response-encrypted-header-changed", "response-encrypted-header.txt",
        urllib.parse.urlencode({"response": g.b64u(json.dumps(relabelled, separators=(",", ":")).encode()) + "." + rest}),
        undecryptable, tx=encrypted,
    )
    # The same header values written with other whitespace: the key is the
    # same, only the additional authenticated data differs. It must be the
    # header exactly as it was sent.
    original = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
    respaced = g.b64u(json.dumps(original).encode())
    assert respaced != header
    case(
        "response-encrypted-header-reencoded", "response-encrypted-respaced.txt",
        urllib.parse.urlencode({"response": respaced + "." + rest}), undecryptable, tx=encrypted,
    )
    for name, extra in [
        ("key-wrapping", {"alg": "ECDH-ES+A256KW"}),
        ("cbc", {"enc": "A128CBC-HS256"}),
        ("compressed", {"zip": "DEF"}),
        ("x25519", {"epk": {"kty": "OKP", "crv": "X25519", "x": g.b64u(bytes(32))}}),
        # Not a point on the curve: must be refused, not multiplied.
        ("point-off-curve", {"epk": dict(wallet_jwk, y=g.b64u(bytes(31) + b"\x01"))}),
    ]:
        case(
            f"response-encrypted-{name}", f"response-encrypted-{name}.txt", sealed(inside, header_extra=extra),
            undecryptable, tx=encrypted,
        )
    case("response-encrypted-not-requested", "response-encrypted-sdjwt.txt", sealed(inside), undecryptable)
    case(
        "response-encrypted-payload-not-json", "response-encrypted-text.txt",
        urllib.parse.urlencode({"response": jwe.encrypt(b"vp_token=x", enc_key, wallet_key, wallet_jwk, kid=enc_kid)}),
        outcome("rejected", "RESPONSE_MALFORMED", used=False), tx=encrypted,
    )
    case(
        "response-encrypted-and-plain", "response-encrypted-and-plain.txt",
        sealed(inside) + "&" + form({"student_0": [student]}, state=None),
        outcome("rejected", "RESPONSE_MALFORMED", used=False), tx=encrypted,
    )
    # The state beside the JWE and the one inside must be the same.
    case(
        "response-encrypted-two-states", "response-encrypted-two-states.txt", sealed(inside, state="state-of-another-session-1"),
        outcome("rejected", "RESPONSE_STATE_MISMATCH", used=False), tx=encrypted,
    )
    case(
        "response-encrypted-other-state", "response-encrypted-other-state.txt",
        sealed({"vp_token": {"student_0": [student]}, "state": "state-of-another-session-1"}),
        outcome("rejected", "RESPONSE_STATE_MISMATCH", used=False), tx=encrypted,
    )
    case("response-encrypted-replayed", "response-encrypted-sdjwt.txt", sealed(inside), outcome("rejected", "TRANSACTION_ALREADY_USED"), tx=encrypted_used)
    # Encryption was asked for: valid presentations in the clear are refused.
    case(
        "response-not-encrypted", "response-sdjwt.txt", form({"student_0": [student]}),
        outcome("rejected", "RESPONSE_NOT_ENCRYPTED"), tx=encrypted,
    )
    # An error is the one thing a wallet may return unencrypted (8.3.1) ...
    case("response-error-unencrypted", "response-error.txt", form(None, error="access_denied"), outcome("rejected", "RESPONSE_ERROR_RETURNED"), tx=encrypted)
    # ... and it may as well encrypt it.
    case(
        "response-error-encrypted", "response-encrypted-error.txt", sealed({"error": "access_denied", "state": STATE}),
        outcome("rejected", "RESPONSE_ERROR_RETURNED"), tx=encrypted,
    )

    # The verifier's request signing key, with a certificate under the test root.
    verifier_key = g.ensure_key("verifier-es256", "p256")
    verifier_cert = g.ensure_issued(
        verifier_key, "verifier-san-cert", "/C=JP/O=Example Verifier/CN=verifier.example.org", g.ROOT_EC, g.KEYS / "root-ca.der", 40,
        extensions="subjectAltName=DNS:verifier.example.org\n",
    )

    def pem(der: bytes) -> str:
        body = base64.b64encode(der).decode()
        lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
        return f"-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n"

    (g.KEYS / "verifier-chain.pem").write_text(pem(verifier_cert))
    (g.KEYS / "issuer-es256-cert.pem").write_text(pem(g.ISSUER_CERT))
    (g.KEYS / "verifier-jwk.json").write_text(json.dumps(g.ec_jwk(verifier_key), indent=2) + "\n")
    hashed_id = "x509_hash:" + g.b64u(g.sha256(verifier_cert))
    (g.KEYS / "verifier-client-id.txt").write_text(hashed_id + "\n")

    # The request HAIP asks for: x509_hash, a signed request object fetched
    # from the request URI, and an encrypted response.
    haip = transaction(
        "transaction-haip.json", clientId=hashed_id, requestUri="https://verifier.example.org/request/1",
        requestUriMethod="get", responseEncryptionKey=stored_key,
    )
    haip_sd = sd(["student_eligibility"], bind=lambda t: kb(t, aud=hashed_id))
    haip_answer = sealed({"vp_token": {"student_0": [haip_sd]}, "state": STATE})
    case("response-haip-sdjwt-accepted", "response-haip-sdjwt.txt", haip_answer, accepted_sd, tx=haip)
    # A transaction whose request is fetched with POST (request_uri_method=post).
    # The wallet's nonce is in the request object only, so the response is the
    # same; this case says that such a stored transaction verifies a response.
    # The fetch itself is covered by the SDK's own tests, not by the manifest.
    haip_post = transaction(
        "transaction-haip-post.json", clientId=hashed_id, requestUri="https://verifier.example.org/request/1",
        requestUriMethod="post", responseEncryptionKey=stored_key,
    )
    case("response-haip-post-accepted", "response-haip-sdjwt.txt", haip_answer, accepted_sd, tx=haip_post)
    haip_mdoc = mdoc(handover(client_id=hashed_id, key=enc_thumbprint), only={"student_eligibility"})
    case(
        "response-haip-mdoc-accepted", "response-haip-mdoc.txt",
        sealed({"vp_token": {"student_1": [haip_mdoc]}, "state": STATE}),
        outcome("accepted", "RESPONSE_SATISFIES_REQUEST", credential("student_1", "accepted", **mdoc_ok)), tx=haip,
    )
    # A holder proof addressed to the response URI client identifier of another request.
    case(
        "response-haip-audience-of-another-client", "response-haip-other-audience.txt",
        sealed({"vp_token": {"student_0": [student]}, "state": STATE}),
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_0", "rejected", query=UNBOUND, presentation_binding=[F, "AUDIENCE_MISMATCH"])),
        tx=haip,
    )

    # An encrypted response with a credential that has a status list: the
    # URL of the list is inside the JWE, so it is named only after decryption.
    def haip_status(idx: int) -> str:
        reference = {"vct": STATUS_VCT, "status": {"status_list": {"idx": idx, "uri": TSL_URL}}}
        presented = sd(["student_eligibility"], bind=lambda t: kb(t, aud=hashed_id), payload_extra=reference)
        return sealed({"vp_token": {"student_0": [presented]}, "state": STATE})

    haip_valid, haip_revoked = haip_status(0), haip_status(1)
    case(
        "response-haip-status-valid", "response-haip-status.txt", haip_valid,
        outcome("accepted", "RESPONSE_SATISFIES_REQUEST", credential("student_0", "accepted", credential_status=[P, "STATUS_VALID"]), requiredResources=[]),
        tx=haip, resources=lists,
    )
    case(
        "response-haip-status-list-not-supplied", "response-haip-status.txt", haip_valid,
        outcome("incomplete", "RESPONSE_CREDENTIAL_INCOMPLETE", credential("student_0", "incomplete", credential_status=[U, "STATUS_RESOURCE_REQUIRED"]), requiredResources=[TSL_URL]),
        tx=haip,
    )
    case(
        "response-haip-status-revoked", "response-haip-status-revoked.txt", haip_revoked,
        outcome("rejected", "RESPONSE_CREDENTIAL_REJECTED", credential("student_0", "rejected", credential_status=[F, "STATUS_REVOKED"])),
        tx=haip, resources=lists,
    )
    # Sent to a request that did not ask for encryption: nothing is read, so no list is asked for.
    case(
        "response-haip-status-not-for-this-request", "response-haip-status.txt", haip_valid,
        outcome("rejected", "RESPONSE_DECRYPTION_FAILED", used=False, requiredResources=[]),
        tx=fresh,
    )

    # ---------------- trusted_authorities (aki) ----------------
    # 6.1.1: the credential is certified by an authority the request names,
    # by the key identifier that a certificate of its chain states.
    root_1, root_2 = g.key_identifier("root-ca"), g.key_identifier("root-ca-2")

    def authorities(*entries: tuple[str, list]) -> dict:
        named = [{"type": kind, "values": values} for kind, values in entries]
        return {
            "credentials": [dict(sd_query, trusted_authorities=named), dict(mdoc_query, trusted_authorities=named)],
            "credential_sets": [{"options": [["student_0"], ["student_1"]]}],
        }

    def aki(*ids: bytes) -> tuple[str, list]:
        return ("aki", [g.b64u(i) for i in ids])

    under_root_1 = transaction("transaction-authority.json", query=authorities(aki(root_1)))
    under_root_2 = transaction("transaction-authority-other.json", query=authorities(aki(root_2)))
    either = transaction("transaction-authority-either.json", query=authorities(aki(root_2, root_1)))
    trust_list = ("etsi_tl", ["https://lotl.example.org/list.xml"])
    listed = transaction("transaction-authority-list.json", query=authorities(trust_list))
    listed_or_root_2 = transaction("transaction-authority-list-or-key.json", query=authorities(aki(root_2), trust_list))

    def chained(*certificates: bytes, **kwargs) -> str:
        x5c = [base64.b64encode(c).decode() for c in certificates]
        return sd(["student_eligibility"], header_extra={"x5c": x5c, "kid": None}, **kwargs)

    by_certificate = ok
    NOT_MATCHED = "DCQL_TRUSTED_AUTHORITY_NOT_MATCHED"

    def named(query_id: str = "student_0", checks: dict = by_certificate, **more) -> dict:
        return outcome("accepted", "RESPONSE_SATISFIES_REQUEST", dict(credential(query_id, "accepted", **checks), queryState="passed", **more))

    def refused(checks: dict = by_certificate) -> dict:
        return outcome(
            "rejected", "RESPONSE_CREDENTIAL_REJECTED",
            dict(credential("student_0", "accepted", query=NOT_MATCHED, **checks), queryState="failed"),
        )

    with_identifier = chained(g.SIGNER_AKI_CERT)
    case("response-authority-sdjwt-accepted", "response-authority-sdjwt.txt", form({"student_0": [with_identifier]}), named(), tx=under_root_1)
    case("response-authority-one-of-two", "response-authority-sdjwt.txt", form({"student_0": [with_identifier]}), named(), tx=either)
    case(
        "response-authority-root-in-chain", "response-authority-chain.txt",
        form({"student_0": [chained(g.SIGNER_AKI_CERT, g.ROOT_CERT)]}), named(), tx=under_root_1,
    )

    def mdoc_under(certificate) -> str:
        device = g.device_signed(handover())
        response = g.device_response(g.mdoc_issuer_signed(x5chain=certificate, only={"student_eligibility"}), device=device)
        return g.b64u(g.cbor(response))

    case(
        "response-authority-mdoc-accepted", "response-authority-mdoc.txt",
        form({"student_1": [mdoc_under(g.SIGNER_AKI_CERT)]}), named("student_1", mdoc_ok), tx=under_root_1,
    )
    # The issuer is trusted, and is not certified by the authority asked for.
    case("response-authority-other", "response-authority-sdjwt.txt", form({"student_0": [with_identifier]}), refused(), tx=under_root_2)
    case(
        "response-authority-mdoc-other", "response-authority-mdoc.txt", form({"student_1": [mdoc_under(g.SIGNER_AKI_CERT)]}),
        outcome(
            "rejected", "RESPONSE_CREDENTIAL_REJECTED",
            dict(credential("student_1", "accepted", query=NOT_MATCHED, **mdoc_ok), queryState="failed"),
        ),
        tx=under_root_2,
    )
    # Certificates after the one a trust anchor issued are not part of the
    # validated path, and what they name does not count. In an mdoc they are
    # not even covered by the issuer signature.
    case(
        "response-authority-certificate-after-path", "response-authority-after-path.txt",
        form({"student_0": [chained(g.SIGNER_AKI_CERT, g.INTERMEDIATE_AKI_CERT)]}), refused(), tx=under_root_2,
    )
    case(
        "response-authority-mdoc-certificate-after-path", "response-authority-mdoc-after-path.txt",
        form({"student_1": [mdoc_under([g.SIGNER_AKI_CERT, g.INTERMEDIATE_AKI_CERT])]}),
        outcome(
            "rejected", "RESPONSE_CREDENTIAL_REJECTED",
            dict(credential("student_1", "accepted", query=NOT_MATCHED, **mdoc_ok), queryState="failed"),
        ),
        tx=under_root_2,
    )
    # Two entries: the credential matches the second.
    case(
        "response-authority-second-entry", "response-authority-sdjwt.txt", form({"student_0": [with_identifier]}), named(),
        tx=transaction("transaction-authority-entries.json", query=authorities(aki(root_2), aki(root_1))),
    )
    # A missing holder proof is a failure, whatever is unknown about the
    # authority: here the chain reaches no trust anchor.
    case(
        "response-authority-unknown-and-no-holder-proof", "response-authority-no-kb.txt",
        form({"student_0": [chained(g.SIGNER_AKI_CERT, bind=None)]}),
        outcome(
            "rejected", "RESPONSE_CREDENTIAL_REJECTED",
            dict(credential("student_0", "incomplete", query=UNBOUND, issuer_signature=[U, "CERTIFICATE_NOT_ANCHORED"]), queryState="failed"),
        ),
        tx=under_root_1, trustPacks=[], localTrust=["trust/pki.json"],
    )
    # A certificate that does not say who issued it matches no key identifier.
    case(
        "response-authority-not-stated", "response-authority-not-stated.txt",
        form({"student_0": [chained(g.SIGNER_CERT)]}), refused(), tx=under_root_1,
    )
    # Verified with a registered key: no certificate authority vouches for it.
    case("response-authority-verified-by-key", "response-sdjwt.txt", form({"student_0": [student]}), refused(ok), tx=under_root_1)
    # A kind of authority that is sent and not evaluated does not decide:
    # the trust store has already said whether the issuer is trusted.
    case(
        "response-authority-type-not-evaluated", "response-sdjwt.txt", form({"student_0": [student]}),
        named(checks=ok, queryDetail="etsi_tl"), tx=listed,
    )
    case(
        "response-authority-other-or-not-evaluated", "response-authority-sdjwt.txt", form({"student_0": [with_identifier]}),
        named(queryDetail="etsi_tl"), tx=listed_or_root_2,
    )

    # A three-level chain: the identifier of the root is named by the
    # intermediate certificate, not by the signer's.
    pki = {
        "schemaVersion": 1, "packId": "example-pki", "version": 1, "issuedAt": "2026-12-01T00:00:00Z",
        "profiles": [{"id": "student.sd-jwt", "attributes": {
            "studentEligibility": {"claim": "student_eligibility", "equals": True},
            "validUntil": {"claim": "enrolled_until"},
        }}],
        "issuers": [{
            "id": "pki-university", "credentialIssuer": g.ISSUER, "displayName": "Example University (PKI)",
            "certificates": [base64.b64encode(g.ROOT2_CERT).decode()],
            "credentials": [{"format": "dc+sd-jwt", "type": g.VCT, "profile": "student.sd-jwt"}],
        }],
    }
    (root / "trust" / "pki.json").write_text(json.dumps(pki, indent=2) + "\n")
    by_pki = dict(trustPacks=[], localTrust=["trust/pki.json"])
    through_intermediate = chained(g.SIGNER_UNDER_INTERMEDIATE_AKI_CERT, g.INTERMEDIATE_AKI_CERT)
    case(
        "response-authority-through-intermediate", "response-authority-intermediate.txt",
        form({"student_0": [through_intermediate]}), named(), tx=under_root_2, **by_pki,
    )
    case(
        "response-authority-intermediate-named", "response-authority-intermediate.txt", form({"student_0": [through_intermediate]}), named(),
        tx=transaction("transaction-authority-intermediate.json", query=authorities(aki(g.key_identifier("intermediate-ca-aki")))), **by_pki,
    )
    case("response-authority-intermediate-other", "response-authority-intermediate.txt", form({"student_0": [through_intermediate]}), refused(), tx=under_root_1, **by_pki)
    # An identifier in a certificate that nobody validated establishes
    # nothing: this chain names root 1, as the request does, and the verifier
    # trusts root 2 only.
    case(
        "response-authority-unvalidated-chain", "response-authority-sdjwt.txt", form({"student_0": [with_identifier]}),
        outcome(
            "incomplete", "RESPONSE_CREDENTIAL_INCOMPLETE",
            dict(credential("student_0", "incomplete", query=NOT_MATCHED, issuer_signature=[U, "CERTIFICATE_NOT_ANCHORED"]), queryState="unknown"),
        ),
        tx=under_root_1, **by_pki,
    )

    # HAIP 6.1: the credential and its status list token each carry the
    # certificate of their signer in x5c, and the issuer is registered by a
    # root certificate alone, so no registered key can stand in for the chain.
    by_root = {
        "schemaVersion": 1, "packId": "example-haip", "version": 1, "issuedAt": "2026-12-01T00:00:00Z",
        "profiles": pki["profiles"],
        "issuers": [{
            "id": "haip-university", "credentialIssuer": g.ISSUER, "displayName": "Example University (HAIP)",
            "certificates": [base64.b64encode(g.ROOT_CERT).decode()],
            "credentials": [{"format": "dc+sd-jwt", "type": STATUS_VCT, "profile": "student.sd-jwt", "status": "required"}],
        }],
    }
    (root / "trust" / "haip.json").write_text(json.dumps(by_root, indent=2) + "\n")
    by_haip = dict(trustPacks=[], localTrust=["trust/haip.json"])

    def list_with(*certificates: bytes) -> str:
        """status/list-1.jwt again (same list, same signing key), with its signer's chain in x5c."""
        claims = {
            "iss": g.ISSUER, "sub": TSL_URL, "iat": now - 3600, "exp": now + 86400, "ttl": 43200,
            "status_list": {"bits": 2, "lst": g.b64u(zlib.compress(bytes([0b11_10_01_00, 0, 0, 0]), 9))},
        }
        x5c = [base64.b64encode(c).decode() for c in certificates]
        return g.jws({"alg": "ES256", "typ": "statuslist+jwt", "x5c": x5c}, g.j(claims), g.ISSUER_EC)

    def list_file(name: str, token: str) -> list:
        (root / "status" / name).write_text(token + "\n")
        return [{"url": TSL_URL, "file": f"status/{name}", "age": 60}]

    certified = list_file("list-1-x5c.jwt", list_with(g.SIGNER_AKI_CERT))
    other_root = list_file("list-1-x5c-other-root.jwt", list_with(g.SIGNER_UNDER_INTERMEDIATE_AKI_CERT, g.INTERMEDIATE_AKI_CERT))

    def haip_certified(idx: int) -> str:
        reference = {"vct": STATUS_VCT, "status": {"status_list": {"idx": idx, "uri": TSL_URL}}}
        presented = chained(g.SIGNER_AKI_CERT, bind=lambda t: kb(t, aud=hashed_id), payload_extra=reference)
        return sealed({"vp_token": {"student_0": [presented]}, "state": STATE})

    def with_list(verdict: str, code: str, state: str, status: str, **more) -> dict:
        return outcome(verdict, code, credential("student_0", verdict, credential_status=[state, status]), **more)

    certified_valid, certified_revoked = haip_certified(0), haip_certified(1)
    case(
        "response-haip-x5c-status-valid", "response-haip-x5c-status.txt", certified_valid,
        outcome(
            "accepted", "RESPONSE_SATISFIES_REQUEST",
            credential("student_0", "accepted", issuer_signature=[P, "SIGNATURE_VALID"], issuer_trust=[P, "ISSUER_TRUSTED"], credential_status=[P, "STATUS_VALID"]),
            requiredResources=[],
        ),
        tx=haip, resources=certified, **by_haip,
    )
    case(
        "response-haip-x5c-status-revoked", "response-haip-x5c-status-revoked.txt", certified_revoked,
        with_list("rejected", "RESPONSE_CREDENTIAL_REJECTED", F, "STATUS_REVOKED"), tx=haip, resources=certified, **by_haip,
    )
    # A list without a certificate: the issuer's key is not registered here, so nothing vouches for it.
    case(
        "response-haip-x5c-status-list-without-certificate", "response-haip-x5c-status.txt", certified_valid,
        with_list("incomplete", "RESPONSE_CREDENTIAL_INCOMPLETE", U, "STATUS_LIST_SIGNATURE_UNVERIFIED"), tx=haip, resources=lists, **by_haip,
    )
    # A list certified under a root that is not registered for this issuer.
    case(
        "response-haip-x5c-status-list-other-root", "response-haip-x5c-status.txt", certified_valid,
        with_list("incomplete", "RESPONSE_CREDENTIAL_INCOMPLETE", U, "STATUS_LIST_SIGNATURE_UNVERIFIED"), tx=haip, resources=other_root, **by_haip,
    )
    # The same under a trust pack that also registers the issuer's key: that
    # key signed the list, so it is trusted whatever chain comes with it.
    case(
        "response-haip-x5c-status-list-other-root-key-registered", "response-haip-x5c-status.txt", certified_valid,
        with_list("accepted", "RESPONSE_SATISFIES_REQUEST", P, "STATUS_VALID", requiredResources=[]), tx=haip, resources=other_root,
    )

    # What the SDK asks for when every issuer in question is registered by
    # certificate: shared-root-college in trust/students.pack.jwt, and the
    # only issuer of trust/pki.json.
    def default_query(authority: bytes) -> dict:
        return {"credentials": [dict(sd_query, meta={"vct_values": [g.VCT]}, trusted_authorities=[{"type": "aki", "values": [g.b64u(authority)]}])]}

    write("query-authority.json", json.dumps(default_query(root_1), indent=2))
    write("query-authority-pki.json", json.dumps(default_query(root_2), indent=2))

