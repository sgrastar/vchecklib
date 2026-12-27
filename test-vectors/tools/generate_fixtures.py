#!/usr/bin/env python3
"""Generate vchecklib's own positive and negative fixtures.

Everything here is fictional: "Example University" does not exist and the
keys under test-vectors/keys/ are TEST KEYS that must never be trusted.

The generator is deliberately independent of the vchecklib implementation:
it uses only the Python standard library for encoding and the `openssl`
command line tool for key generation and signing, so that an encoding bug in
vchecklib cannot be mirrored into the fixtures.

    python3 test-vectors/tools/generate_fixtures.py

Existing keys are reused; delete test-vectors/keys/ to rotate them.
ECDSA signatures are randomized, so regenerated files differ byte-for-byte
from the committed ones while remaining equivalent.
"""
import base64
import hashlib
import json
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEYS = ROOT / "keys"
FIXTURES = ROOT / "fixtures"
INVALID = ROOT / "invalid"


def ts(text: str) -> int:
    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())


NOW = "2026-12-26T00:00:00Z"
ISSUED = "2026-04-01T00:00:00Z"
EXPIRES = "2027-03-31T23:59:59Z"
ISSUER = "https://issuer.example.edu"
VCT = "https://credentials.example.edu/student_id"
DOC_TYPE = "edu.example.student_id.1"
NAMESPACE = "edu.example.student_id.1"

# --------------------------------------------------------------------------
# openssl helpers


def sh(*args: str, stdin: bytes | None = None) -> bytes:
    return subprocess.run(args, input=stdin, capture_output=True, check=True).stdout


def ensure_key(name: str, kind: str) -> Path:
    path = KEYS / f"{name}.pem"
    if not path.exists():
        KEYS.mkdir(parents=True, exist_ok=True)
        if kind == "p256":
            sh("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(path))
        else:
            sh("openssl", "genpkey", "-algorithm", "ED25519", "-out", str(path))
    return path


def public_der(key: Path) -> bytes:
    return sh("openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER")


def p256_xy(key: Path) -> tuple[bytes, bytes]:
    point = public_der(key)[-65:]
    assert point[0] == 4
    return point[1:33], point[33:]


def ed25519_public(key: Path) -> bytes:
    return public_der(key)[-32:]


def der_int(data: bytes, at: int) -> tuple[int, int]:
    assert data[at] == 0x02
    length = data[at + 1]
    return int.from_bytes(data[at + 2 : at + 2 + length], "big"), at + 2 + length


def es256_sign(key: Path, message: bytes) -> bytes:
    der = sh("openssl", "dgst", "-sha256", "-sign", str(key), stdin=message)
    assert der[0] == 0x30
    r, at = der_int(der, 2)
    s, _ = der_int(der, at)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ed25519_sign(key: Path, message: bytes) -> bytes:
    with tempfile.NamedTemporaryFile() as f:
        f.write(message)
        f.flush()
        return sh("openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", f.name)


def ensure_certificate(key: Path, name: str) -> bytes:
    path = KEYS / f"{name}.der"
    if not path.exists():
        sh(
            "openssl", "req", "-x509", "-new", "-key", str(key), "-sha256", "-days", "3650",
            "-subj", "/C=JP/O=Example University/CN=Example University Test Document Signer",
            "-outform", "DER", "-out", str(path),
        )
    return path.read_bytes()


def ensure_root(key: Path, name: str, subject: str, path_len: str = ",pathlen:0", validity: tuple = ("-days", "3650")) -> bytes:
    """A self-signed CA certificate; by default one that may issue end-entity certificates only."""
    path = KEYS / f"{name}.der"
    if not path.exists():
        sh(
            "openssl", "req", "-x509", "-new", "-key", str(key), "-sha256", *validity, "-subj", subject,
            "-addext", f"basicConstraints=critical,CA:TRUE{path_len}",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-outform", "DER", "-out", str(path),
        )
    return path.read_bytes()


def ensure_issued(
    key: Path, name: str, subject: str, ca_key: Path, ca_cert: Path, serial: int, ca: bool = False, extensions: str = "",
    validity: tuple = ("-days", "3650"),
) -> bytes:
    """A certificate for `key`, signed with `ca_key` and naming `ca_cert` as issuer."""
    path = KEYS / f"{name}.der"
    if not path.exists():
        with tempfile.TemporaryDirectory() as tmp:
            csr, ext = Path(tmp) / "csr.pem", Path(tmp) / "ext.cnf"
            ext.write_text((
                "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n" if ca
                else "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            ) + extensions)
            sh("openssl", "req", "-new", "-key", str(key), "-subj", subject, "-out", str(csr))
            sh(
                "openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAform", "DER",
                "-CAkey", str(ca_key), "-set_serial", str(serial), *validity, "-sha256",
                "-extfile", str(ext), "-outform", "DER", "-out", str(path),
            )
    return path.read_bytes()


# --------------------------------------------------------------------------
# encodings


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def j(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, rem = divmod(n, 58)
        out = B58[rem] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


class Tag:
    def __init__(self, tag: int, value):
        self.tag, self.value = tag, value


class Raw:
    """Already-encoded CBOR."""

    def __init__(self, data: bytes):
        self.data = data


def cbor_head(major: int, value: int) -> bytes:
    m = major << 5
    if value < 24:
        return bytes([m | value])
    for bits, code in ((8, 24), (16, 25), (32, 26), (64, 27)):
        if value < 1 << bits:
            return bytes([m | code]) + value.to_bytes(bits // 8, "big")
    raise ValueError(value)


def cbor(obj) -> bytes:
    if isinstance(obj, Raw):
        return obj.data
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if obj is None:
        return b"\xf6"
    if isinstance(obj, int):
        return cbor_head(0, obj) if obj >= 0 else cbor_head(1, -1 - obj)
    if isinstance(obj, bytes):
        return cbor_head(2, len(obj)) + obj
    if isinstance(obj, str):
        data = obj.encode()
        return cbor_head(3, len(data)) + data
    if isinstance(obj, (list, tuple)):
        return cbor_head(4, len(obj)) + b"".join(cbor(x) for x in obj)
    if isinstance(obj, dict):
        return cbor_head(5, len(obj)) + b"".join(cbor(k) + cbor(v) for k, v in obj.items())
    if isinstance(obj, Tag):
        return cbor_head(6, obj.tag) + cbor(obj.value)
    raise TypeError(type(obj))


def jcs(obj) -> bytes:
    """RFC 8785 for the value shapes used in these fixtures (no floats; ASCII
    keys, so code point order equals UTF-16 order)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# --------------------------------------------------------------------------
# keys

ISSUER_EC = ensure_key("issuer-es256", "p256")
ISSUER_ED = ensure_key("issuer-ed25519", "ed25519")
HOLDER_EC = ensure_key("holder-es256", "p256")
OTHER_EC = ensure_key("other-es256", "p256")
ISSUER_CERT = ensure_certificate(ISSUER_EC, "issuer-es256-cert")

# A two-level PKI: a root, the document signer it issued, a second root with
# the same name but another key, and a certificate "issued" by the document
# signer, which is not a CA.
ROOT_EC = ensure_key("root-ca-es256", "p256")
ROOT_SUBJECT = "/C=JP/O=Example Trust Services/CN=Example Test Root CA"
SIGNER_SUBJECT = "/C=JP/O=Example University/CN=Example University Document Signer 2026"
ROOT_CERT = ensure_root(ROOT_EC, "root-ca", ROOT_SUBJECT)
SIGNER_CERT = ensure_issued(ISSUER_EC, "issuer-es256-signer-cert", SIGNER_SUBJECT, ROOT_EC, KEYS / "root-ca.der", 2)
(KEYS / "root-ca.pem").write_bytes(sh("openssl", "x509", "-in", str(KEYS / "root-ca.der"), "-inform", "DER", "-outform", "PEM"))
# The same root before it was renewed: same name and key, validity long over.
EXPIRED_ROOT_CERT = ensure_root(
    ROOT_EC, "root-ca-expired", ROOT_SUBJECT,
    validity=("-not_before", "20200101000000Z", "-not_after", "20210101000000Z"),
)
# A three-level PKI. The same intermediate CA is certified twice: by a root
# that allows intermediates, and by ROOT_CERT, whose pathLenConstraint is 0.
ROOT2_EC = ensure_key("root-ca-2-es256", "p256")
INTERMEDIATE_EC = ensure_key("intermediate-ca-es256", "p256")
INTERMEDIATE_SUBJECT = "/C=JP/O=Example Trust Services/CN=Example Test Issuing CA"
ROOT2_CERT = ensure_root(ROOT2_EC, "root-ca-2", "/C=JP/O=Example Trust Services/CN=Example Test Root CA 2", path_len="")
INTERMEDIATE_CERT = ensure_issued(
    INTERMEDIATE_EC, "intermediate-ca", INTERMEDIATE_SUBJECT, ROOT2_EC, KEYS / "root-ca-2.der", 4, ca=True,
)
INTERMEDIATE_UNDER_ROOT1_CERT = ensure_issued(
    INTERMEDIATE_EC, "intermediate-ca-under-root-1", INTERMEDIATE_SUBJECT, ROOT_EC, KEYS / "root-ca.der", 5, ca=True,
)
SIGNER_UNDER_INTERMEDIATE_CERT = ensure_issued(
    ISSUER_EC, "issuer-es256-signer-under-intermediate-cert", SIGNER_SUBJECT,
    INTERMEDIATE_EC, KEYS / "intermediate-ca.der", 6,
)
# The same signers with an authorityKeyIdentifier, which the certificates
# above do not have: what DCQL `trusted_authorities` of type `aki` compares.
NAMES_ISSUER = "authorityKeyIdentifier=keyid\n"
# Stated, so that the certificates are valid at the time of the fixtures whenever they are made.
FROM_DECEMBER = ("-not_before", "20261201000000Z", "-not_after", "20361201000000Z")
SIGNER_AKI_CERT = ensure_issued(
    ISSUER_EC, "issuer-es256-signer-aki-cert", SIGNER_SUBJECT, ROOT_EC, KEYS / "root-ca.der", 7, extensions=NAMES_ISSUER,
    validity=FROM_DECEMBER,
)
INTERMEDIATE_AKI_CERT = ensure_issued(
    INTERMEDIATE_EC, "intermediate-ca-aki", INTERMEDIATE_SUBJECT, ROOT2_EC, KEYS / "root-ca-2.der", 8, ca=True,
    extensions="subjectKeyIdentifier=hash\n" + NAMES_ISSUER, validity=FROM_DECEMBER,
)
SIGNER_UNDER_INTERMEDIATE_AKI_CERT = ensure_issued(
    ISSUER_EC, "issuer-es256-signer-under-intermediate-aki-cert", SIGNER_SUBJECT,
    INTERMEDIATE_EC, KEYS / "intermediate-ca-aki.der", 9, extensions=NAMES_ISSUER, validity=FROM_DECEMBER,
)


def key_identifier(name: str, extension: str = "subjectKeyIdentifier") -> bytes:
    """The key identifier of a certificate extension, as OpenSSL prints it."""
    text = sh("openssl", "x509", "-inform", "DER", "-in", str(KEYS / f"{name}.der"), "-noout", "-ext", extension).decode()
    digits = [line.strip() for line in text.splitlines() if ":" in line and "X509v3" not in line][0]
    return bytes.fromhex(digits.removeprefix("keyid:").replace(":", ""))


IMPOSTOR_ROOT_CERT = ensure_root(OTHER_EC, "impostor-root-ca", ROOT_SUBJECT)
ISSUED_BY_NON_CA_CERT = ensure_issued(
    OTHER_EC, "issued-by-non-ca-cert", "/C=JP/O=Example/CN=Issued By A Non-CA",
    ISSUER_EC, KEYS / "issuer-es256-signer-cert.der", 3,
)


def ec_jwk(key: Path, kid: str | None = None) -> dict:
    x, y = p256_xy(key)
    jwk = {"kty": "EC", "crv": "P-256", "x": b64u(x), "y": b64u(y)}
    if kid:
        jwk["kid"] = kid
    return jwk


ISSUER_KID = "issuer-key-1"
ISSUER_JWK = ec_jwk(ISSUER_EC, ISSUER_KID)
HOLDER_JWK = ec_jwk(HOLDER_EC)
ISSUER_DID_KEY = "did:key:z" + base58(b"\xed\x01" + ed25519_public(ISSUER_ED))
ISSUER_DID_KEY_URL = ISSUER_DID_KEY + "#" + ISSUER_DID_KEY.split(":")[-1]
HOLDER_ED = ensure_key("holder-ed25519", "ed25519")
HOLDER_DID_KEY = "did:key:z" + base58(b"\xed\x01" + ed25519_public(HOLDER_ED))
ISSUER_DID_JWK = "did:jwk:" + b64u(j(ec_jwk(ISSUER_EC)))
HOLDER_DID_JWK = "did:jwk:" + b64u(j(HOLDER_JWK))

# --------------------------------------------------------------------------
# JOSE


def jws(header: dict, payload: bytes, key: Path | None, alg: str | None = None) -> str:
    signing_input = f"{b64u(j(header))}.{b64u(payload)}".encode()
    alg = alg or header["alg"]
    if key is None:
        signature = b""
    elif alg == "EdDSA":
        signature = ed25519_sign(key, signing_input)
    else:
        signature = es256_sign(key, signing_input)
    return f"{signing_input.decode()}.{b64u(signature)}"


SALT_COUNTER = 0


def salt() -> str:
    global SALT_COUNTER
    SALT_COUNTER += 1
    return b64u(sha256(f"vchecklib-test-salt-{SALT_COUNTER}".encode())[:16])


def disclosure(name: str | None, value) -> str:
    content = [salt(), value] if name is None else [salt(), name, value]
    return b64u(json.dumps(content, ensure_ascii=False).encode())


def digest(d: str) -> str:
    return b64u(sha256(d.encode()))


def student_sd_jwt(
    *,
    key: Path = ISSUER_EC,
    header_extra: dict | None = None,
    payload_extra: dict | None = None,
    typ: str = "dc+sd-jwt",
    alg: str = "ES256",
    sign_with: Path | None = ISSUER_EC,
    sd_claims: dict | None = None,
    extra_sd_digests: list[str] | None = None,
) -> tuple[str, dict[str, str]]:
    """Returns (issuer-signed JWT, {claim name: disclosure})."""
    claims = sd_claims or {
        "student_eligibility": True,
        "full_name": "山田 花子",
        "student_number": "S-2026-00042",
    }
    disclosures = {name: disclosure(name, value) for name, value in claims.items()}
    decoy = b64u(sha256(b"vchecklib-decoy"))
    payload = {
        "iss": ISSUER,
        "iat": ts(ISSUED),
        "nbf": ts(ISSUED),
        "exp": ts(EXPIRES),
        "vct": VCT,
        "institution": "Example University",
        "cnf": {"jwk": HOLDER_JWK},
        "_sd_alg": "sha-256",
        "_sd": sorted([digest(d) for d in disclosures.values()] + [decoy] + (extra_sd_digests or [])),
    }
    payload.update(payload_extra or {})
    payload = {k: v for k, v in payload.items() if v is not None}
    header = {"alg": alg, "typ": typ, "kid": ISSUER_KID}
    header.update(header_extra or {})
    header = {k: v for k, v in header.items() if v is not None}
    return jws(header, j(payload), sign_with if sign_with else None, alg="ES256"), disclosures


def present(jwt: str, disclosures: list[str]) -> str:
    return "~".join([jwt] + disclosures) + "~"


def with_kb(sd_jwt: str, key: Path = HOLDER_EC, sd_hash: str | None = None, age: int = 30) -> str:
    payload = {
        "iat": ts(NOW) - age,
        "aud": "https://verifier.example.org",
        "nonce": "n-0S6_WzA2Mj",
        "sd_hash": sd_hash or b64u(sha256(sd_jwt.encode())),
    }
    return sd_jwt + jws({"alg": "ES256", "typ": "kb+jwt"}, j(payload), key)


# --------------------------------------------------------------------------
# mdoc


def mdoc_issuer_signed(
    *,
    valid_until: str = EXPIRES,
    tamper_element: bool = False,
    tamper_signature: bool = False,
    sign_with: Path = ISSUER_EC,
    x5chain=ISSUER_CERT,
    only: set | None = None,
    status: dict | None = None,
) -> dict:
    """`only`: the data elements the holder discloses; the MSO covers all of them.
    `status`: the Status structure of the MSO (ISO/IEC 18013-5 second edition)."""
    elements = [
        ("institution", "Example University"),
        ("student_eligibility", True),
        ("full_name", "山田 花子"),
        ("valid_until", Tag(1004, "2027-03-31")),
        ("portrait", bytes.fromhex("ffd8ffe000104a46494600010100000100010000ffd9")),
    ]
    items, digests = [], {}
    for digest_id, (identifier, value) in enumerate(elements):
        inner = cbor({
            "digestID": digest_id,
            "random": sha256(f"vchecklib-mdoc-random-{digest_id}".encode())[:16],
            "elementIdentifier": identifier,
            "elementValue": value,
        })
        tagged = cbor(Tag(24, inner))
        digests[digest_id] = sha256(tagged)
        if tamper_element and identifier == "student_eligibility":
            tagged = cbor(Tag(24, inner.replace(cbor(True), cbor(False))))
            assert tagged != cbor(Tag(24, inner))
        if only is None or identifier in only:
            items.append(Raw(tagged))
    hx, hy = p256_xy(HOLDER_EC)
    mso = {
        "version": "1.0",
        "digestAlgorithm": "SHA-256",
        "valueDigests": {NAMESPACE: digests},
        "deviceKeyInfo": {"deviceKey": {1: 2, -1: 1, -2: hx, -3: hy}},
        "docType": DOC_TYPE,
        "validityInfo": {
            "signed": Tag(0, ISSUED),
            "validFrom": Tag(0, ISSUED),
            "validUntil": Tag(0, valid_until),
        },
    }
    if status is not None:
        mso["status"] = status
    payload = cbor(Tag(24, cbor(mso)))
    protected = cbor({1: -7})
    signature = es256_sign(sign_with, cbor(["Signature1", protected, b"", payload]))
    if tamper_signature:
        signature = signature[:-1] + bytes([signature[-1] ^ 1])
    return {
        "nameSpaces": {NAMESPACE: items},
        "issuerAuth": [protected, {33: x5chain}, payload, signature],
    }


def session_transcript(label: str) -> bytes:
    """A SessionTranscript in the OpenID4VP handover shape: no device
    engagement, no reader key, and a handover that hashes the session."""
    return cbor([None, None, ["OpenID4VPHandover", sha256(label.encode())]])


SESSION = session_transcript("vchecklib test session 1")
OTHER_SESSION = session_transcript("vchecklib test session 2")


def device_signed(transcript: bytes = SESSION, key: Path = HOLDER_EC, mac: bool = False) -> dict:
    """DeviceSigned with mdoc ECDSA authentication (ISO 18013-5 section 9.1.3.6)."""
    name_spaces = cbor(Tag(24, cbor({})))
    authentication = cbor(Tag(24, cbor(["DeviceAuthentication", Raw(transcript), DOC_TYPE, Raw(name_spaces)])))
    if mac:
        protected = cbor({1: 5})
        return {"nameSpaces": Raw(name_spaces), "deviceAuth": {"deviceMac": [protected, {}, None, bytes(32)]}}
    protected = cbor({1: -7})
    signature = es256_sign(key, cbor(["Signature1", protected, b"", authentication]))
    return {"nameSpaces": Raw(name_spaces), "deviceAuth": {"deviceSignature": [protected, {}, None, signature]}}


def device_response(issuer_signed: dict, doc_type: str = DOC_TYPE, count: int = 1, device: dict | None = None) -> dict:
    document = {"docType": doc_type, "issuerSigned": issuer_signed}
    if device is not None:
        document["deviceSigned"] = device
    return {"version": "1.0", "documents": [document for _ in range(count)], "status": 0}


# --------------------------------------------------------------------------
# W3C

SUBJECT = {
    "id": HOLDER_DID_JWK,
    "institution": "Example University",
    "studentEligibility": True,
    "fullName": "山田 花子",
}


def vc11_payload(**overrides) -> dict:
    payload = {
        "iss": ISSUER_DID_KEY,
        "sub": HOLDER_DID_JWK,
        "nbf": ts(ISSUED),
        "exp": ts(EXPIRES),
        "jti": "urn:uuid:3f0c1c2e-6d9a-4a55-9d0e-3b6c1a7f0001",
        "vc": {
            "@context": ["https://www.w3.org/2018/credentials/v1", "https://credentials.example.edu/contexts/student/v1"],
            "type": ["VerifiableCredential", "StudentIdCredential"],
            "credentialSubject": SUBJECT,
        },
    }
    payload.update(overrides)
    return payload


def vc11(**overrides) -> str:
    return jws({"alg": "EdDSA", "typ": "JWT", "kid": ISSUER_DID_KEY_URL}, j(vc11_payload(**overrides)), ISSUER_ED)


def vc20_document(issuer: str) -> dict:
    return {
        "@context": ["https://www.w3.org/ns/credentials/v2", "https://credentials.example.edu/contexts/student/v2"],
        "id": "urn:uuid:3f0c1c2e-6d9a-4a55-9d0e-3b6c1a7f0002",
        "type": ["VerifiableCredential", "StudentIdCredential"],
        "issuer": {"id": issuer, "name": "Example University"},
        "validFrom": ISSUED,
        "validUntil": EXPIRES,
        "credentialSubject": SUBJECT,
    }


def vc20(**overrides) -> str:
    payload = vc20_document(ISSUER_DID_JWK)
    payload.update(overrides)
    return jws({"alg": "ES256", "typ": "vc+jwt", "kid": ISSUER_DID_JWK + "#0"}, j(payload), ISSUER_EC)


def di_credential(cryptosuite: str = "eddsa-jcs-2022", subject: dict | None = None) -> dict:
    document = vc20_document(ISSUER_DID_KEY)
    if subject is not None:
        document["credentialSubject"] = subject
    proof = {
        "type": "DataIntegrityProof",
        "cryptosuite": cryptosuite,
        "created": ISSUED,
        "verificationMethod": ISSUER_DID_KEY_URL,
        "proofPurpose": "assertionMethod",
        # Create Proof (vc-di-eddsa section 3.3.1) copies the document's
        # @context into the proof options before hashing them.
        "@context": document["@context"],
    }
    signature = ed25519_sign(ISSUER_ED, sha256(jcs(proof)) + sha256(jcs(document)))
    proof["proofValue"] = "z" + base58(signature)
    document["proof"] = proof
    return document


def di_presentation(
    credentials: list, challenge: str = "n-0S6_WzA2Mj", domain="https://verifier.example.org",
    created: str = "2026-12-25T23:59:30Z",
) -> dict:
    """A W3C VP 2.0 secured by the holder with an eddsa-jcs-2022 authentication proof."""
    document = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiablePresentation"],
        "holder": HOLDER_DID_KEY,
        "verifiableCredential": credentials,
    }
    proof = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": created,
        "verificationMethod": HOLDER_DID_KEY + "#" + HOLDER_DID_KEY.split(":")[-1],
        "proofPurpose": "authentication",
        "challenge": challenge,
        "domain": domain,
        "@context": document["@context"],
    }
    signature = ed25519_sign(HOLDER_ED, sha256(jcs(proof)) + sha256(jcs(document)))
    proof["proofValue"] = "z" + base58(signature)
    document["proof"] = proof
    return document


def vp11(credentials: list, holder: str | None = None, header: dict | None = None, key: Path = HOLDER_EC, iss=HOLDER_DID_JWK) -> str:
    payload = {
        "iss": iss,
        "aud": "https://verifier.example.org",
        "nonce": "n-0S6_WzA2Mj",
        "iat": ts(NOW) - 30,
        "exp": ts(NOW) + 300,
        "vp": {
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": ["VerifiablePresentation"],
            "verifiableCredential": credentials,
        },
    }
    if holder is not None:
        payload["vp"]["holder"] = holder
    return jws(header or {"alg": "ES256", "typ": "JWT", "kid": HOLDER_DID_JWK + "#0"}, j(payload), key)


# --------------------------------------------------------------------------
# manifest

CASES: list[dict] = []
PACK_ERRORS: list[dict] = []
P, F, U, NA, NR = "passed", "failed", "unknown", "not_applicable", "not_run"
KNOWN = ["keys/issuer-jwks.json"]


def flip_last(text: str) -> str:
    """Change one base64url character without leaving the alphabet."""
    return text[:-2] + ("A" if text[-2] != "A" else "B") + text[-1]


def case(case_id: str, directory: Path, name: str, content, expect: dict, **options) -> None:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
        encoding = "binary"
    else:
        path.write_text(content + "\n")
        encoding = "text"
    again(case_id, str(path.relative_to(ROOT)), encoding, expect, **options)


def again(case_id: str, file: str, encoding: str, expect: dict, **options) -> None:
    """Another case over a file that already exists, with different options."""
    failed = [name for name, (state, _) in expect.get("checks", {}).items() if state == F]
    if failed and expect["verdict"] != "rejected":
        raise AssertionError(f"{case_id}: {failed} failed, so the verdict must be rejected")
    assert case_id not in [c["id"] for c in CASES], case_id
    entry = {"id": case_id, "file": file, "encoding": encoding}
    entry.update(options)
    entry["expect"] = expect
    CASES.append(entry)


def main() -> None:
    KEYS.mkdir(parents=True, exist_ok=True)
    (KEYS / "issuer-jwks.json").write_text(json.dumps({"keys": [ISSUER_JWK]}, indent=2) + "\n")
    (KEYS / "issuer-did-key.txt").write_text(ISSUER_DID_KEY + "\n")

    # ---------------- SD-JWT VC ----------------
    jwt, d = student_sd_jwt()
    disclosed = [d["student_eligibility"], d["full_name"]]
    sd_checks = {
        "format": [P, "FORMAT_RECOGNIZED"],
        "issuer_signature": [P, "SIGNATURE_VALID"],
        "disclosed_claims_integrity": [P, "DISCLOSURES_VALID"],
        "time_validity": [P, "WITHIN_VALIDITY"],
        "issuer_trust": [NR, "TRUST_NOT_EVALUATED"],
        "credential_status": [NA, "STATUS_NOT_PROVIDED"],
        "presentation_binding": [NA, "NO_PRESENTATION"],
        "holder_binding": [U, "HOLDER_PROOF_NOT_PRESENTED"],
        "profile_match": [NA, "PROFILE_NOT_EVALUATED"],
        "human_check": [NA, "HUMAN_CHECK_NOT_REQUESTED"],
    }
    sd_claims = {"institution": "Example University", "student_eligibility": True, "full_name": "山田 花子"}
    sd_expect = {
        "verdict": "inspected",
        "format": "dc+sd-jwt",
        "issuerId": ISSUER,
        "keySource": "caller_supplied",
        "checks": sd_checks,
        "claims": sd_claims,
        "claimIntegrity": "verified",
        "absentClaims": ["student_number", "cnf", "_sd", "exp"],
    }
    case("sdjwt-student-id", FIXTURES, "student-id.sdjwt", present(jwt, disclosed), sd_expect, knownKeys=KNOWN)

    kb_checks = dict(sd_checks, presentation_binding=[U, "PRESENTATION_CONTEXT_REQUIRED"], holder_binding=[P, "HOLDER_PROOF_VALID"])
    case(
        "sdjwt-student-id-key-binding", FIXTURES, "student-id-kb.sdjwt", with_kb(present(jwt, disclosed)),
        dict(sd_expect, checks=kb_checks), knownKeys=KNOWN,
    )

    # The same presentation, checked against what the verifier asked for.
    kb_file = "fixtures/student-id-kb.sdjwt"
    asked = {"nonce": "n-0S6_WzA2Mj", "audience": "https://verifier.example.org"}
    bound = lambda state, code, verdict="inspected": dict(  # noqa: E731
        sd_expect, verdict=verdict, checks=dict(kb_checks, presentation_binding=[state, code]),
    )
    again(
        "sdjwt-key-binding-expected-session", kb_file, "text", bound(P, "PRESENTATION_BINDING_VALID"),
        knownKeys=KNOWN, presentation=asked,
    )
    again(
        "sdjwt-key-binding-fresh-enough", kb_file, "text", bound(P, "PRESENTATION_BINDING_VALID"),
        knownKeys=KNOWN, presentation=dict(asked, maxAge=300),
    )
    again(
        "sdjwt-key-binding-nonce-only", kb_file, "text", bound(U, "PRESENTATION_CONTEXT_REQUIRED"),
        knownKeys=KNOWN, presentation={"nonce": asked["nonce"]},
    )
    again(
        "sdjwt-key-binding-wrong-nonce", kb_file, "text", bound(F, "NONCE_MISMATCH", "rejected"),
        knownKeys=KNOWN, presentation=dict(asked, nonce="a-nonce-from-another-session"),
    )
    again(
        "sdjwt-key-binding-wrong-audience", kb_file, "text", bound(F, "AUDIENCE_MISMATCH", "rejected"),
        knownKeys=KNOWN, presentation=dict(asked, audience="https://another-verifier.example"),
    )
    again(
        "sdjwt-key-binding-audience-only", kb_file, "text", bound(U, "PRESENTATION_CONTEXT_REQUIRED"),
        knownKeys=KNOWN, presentation={"audience": asked["audience"]},
    )
    # A maximum age alone bounds the age, and establishes no binding.
    again(
        "sdjwt-key-binding-max-age-only", kb_file, "text", bound(U, "PRESENTATION_CONTEXT_REQUIRED"),
        knownKeys=KNOWN, presentation={"maxAge": 300},
    )
    # Without the issuer key the holder proof is not established, so neither is the binding.
    again(
        "sdjwt-key-binding-expected-session-issuer-key-unknown", kb_file, "text",
        {
            "verdict": "inspected", "claimIntegrity": "unverified",
            "checks": {"holder_binding": [U, "HOLDER_KEY_NOT_AUTHENTICATED"], "presentation_binding": [NR, "NOT_EVALUATED"]},
        },
        presentation=asked,
    )
    case(
        "sdjwt-key-binding-stale", INVALID, "sdjwt-key-binding-stale.sdjwt", with_kb(present(jwt, disclosed), age=3600),
        bound(F, "PRESENTATION_PROOF_TIME_INVALID", "rejected"), knownKeys=KNOWN, presentation=dict(asked, maxAge=300),
    )
    again(
        "sdjwt-key-binding-stale-max-age-only", "invalid/sdjwt-key-binding-stale.sdjwt", "text",
        bound(F, "PRESENTATION_PROOF_TIME_INVALID", "rejected"), knownKeys=KNOWN, presentation={"maxAge": 300},
    )
    case(
        "sdjwt-key-binding-from-the-future", INVALID, "sdjwt-key-binding-from-the-future.sdjwt",
        with_kb(present(jwt, disclosed), age=-3600),
        bound(F, "PRESENTATION_PROOF_TIME_INVALID", "rejected"), knownKeys=KNOWN, presentation=asked,
    )

    x5c_jwt, x5c_d = student_sd_jwt(header_extra={"x5c": [base64.b64encode(ISSUER_CERT).decode()], "kid": None})
    case(
        "sdjwt-student-id-x5c", FIXTURES, "student-id-x5c.sdjwt",
        present(x5c_jwt, [x5c_d["student_eligibility"]]),
        dict(
            sd_expect, keySource="embedded_certificate",
            claims={"institution": "Example University", "student_eligibility": True},
            absentClaims=["student_number", "full_name"],
            issuerNameSource="unvalidated_certificate",
        ),
    )

    # x5c carrying the signer certificate and the root that issued it.
    chain_jwt, chain_d = student_sd_jwt(
        header_extra={"x5c": [base64.b64encode(c).decode() for c in (SIGNER_CERT, ROOT_CERT)], "kid": None},
    )
    chain_expect = dict(
        sd_expect, claims={"institution": "Example University", "student_eligibility": True},
        absentClaims=["student_number", "full_name"],
    )
    case(
        "sdjwt-x5c-chain-trusted", FIXTURES, "student-id-x5c-chain.sdjwt",
        present(chain_jwt, [chain_d["student_eligibility"]]),
        dict(chain_expect, keySource="trusted_certificate", issuerNameSource="validated_certificate"),
        trustRoots=["keys/root-ca.der"],
    )
    # Carrying a root inside the credential proves nothing by itself.
    again(
        "sdjwt-x5c-chain-no-trust-anchor", "fixtures/student-id-x5c-chain.sdjwt", "text",
        dict(chain_expect, keySource="embedded_certificate", issuerNameSource="unvalidated_certificate"),
    )
    # Once trust anchors are configured, a chain that reaches none of them
    # establishes nothing: the signature is not reported as verified.
    again(
        "sdjwt-x5c-chain-impostor-root", "fixtures/student-id-x5c-chain.sdjwt", "text",
        dict(
            chain_expect, keySource="embedded_certificate", issuerNameSource="unvalidated_certificate",
            claimIntegrity="unverified", checks=dict(sd_checks, issuer_signature=[U, "CERTIFICATE_NOT_ANCHORED"], disclosed_claims_integrity=[U, "INTEGRITY_REQUIRES_SIGNATURE"]),
        ),
        trustRoots=["keys/impostor-root-ca.der"],
    )

    # A key the caller vouches for is enough, whatever the anchors say about the chain.
    again(
        "sdjwt-x5c-chain-unanchored-with-known-key", "fixtures/student-id-x5c-chain.sdjwt", "text",
        dict(chain_expect, keySource="caller_supplied"),
        knownKeys=KNOWN, trustRoots=["keys/impostor-root-ca.der"],
    )
    # A chain that leads to an anchor and breaks a rule fails, even when a
    # key the caller supplied would verify the signature.
    again(
        "sdjwt-x5c-chain-expired-root-with-known-key", "fixtures/student-id-x5c-chain.sdjwt", "text",
        {
            "verdict": "rejected", "format": "dc+sd-jwt", "keySource": None, "claimIntegrity": "failed",
            "checks": {"issuer_signature": [F, "CERTIFICATE_EXPIRED"]},
        },
        knownKeys=KNOWN, trustRoots=["keys/root-ca-expired.der"],
    )

    # The same credential without the issuer key: nothing may be reported as verified.
    case(
        "sdjwt-issuer-key-unknown", INVALID, "sdjwt-issuer-key-unknown.sdjwt", present(jwt, disclosed),
        dict(
            sd_expect, keySource=None, claimIntegrity="unverified",
            checks=dict(
                sd_checks,
                issuer_signature=[U, "KEY_NOT_AVAILABLE"],
                disclosed_claims_integrity=[U, "INTEGRITY_REQUIRES_SIGNATURE"],
            ),
        ),
    )

    # The Key Binding JWT verifies with the cnf key, but nothing vouches for that
    # key while the issuer signature is unverified.
    case(
        "sdjwt-key-binding-issuer-key-unknown", INVALID, "sdjwt-key-binding-issuer-key-unknown.sdjwt",
        with_kb(present(jwt, disclosed)),
        {
            "verdict": "inspected", "format": "dc+sd-jwt", "claimIntegrity": "unverified",
            "checks": {
                "issuer_signature": [U, "KEY_NOT_AVAILABLE"],
                "holder_binding": [U, "HOLDER_KEY_NOT_AUTHENTICATED"],
                "presentation_binding": [NR, "NOT_EVALUATED"],
            },
        },
    )

    head, body, sig = jwt.split(".")
    case(
        "sdjwt-tampered-signature", INVALID, "sdjwt-tampered-signature.sdjwt",
        present(f"{head}.{body}.{flip_last(sig)}", disclosed),
        dict(
            sd_expect, verdict="rejected", keySource=None, claimIntegrity="failed",
            checks=dict(
                sd_checks,
                issuer_signature=[F, "SIGNATURE_INVALID"],
                disclosed_claims_integrity=[F, "SIGNATURE_INVALID"],
            ),
        ),
        knownKeys=KNOWN,
    )

    wrong_jwt, wrong_d = student_sd_jwt(sign_with=OTHER_EC)
    case(
        "sdjwt-signed-by-other-key", INVALID, "sdjwt-signed-by-other-key.sdjwt",
        present(wrong_jwt, [wrong_d["student_eligibility"]]),
        {
            "verdict": "rejected", "format": "dc+sd-jwt", "claimIntegrity": "failed",
            "checks": {"issuer_signature": [F, "SIGNATURE_INVALID"], "disclosed_claims_integrity": [F, "SIGNATURE_INVALID"]},
        },
        knownKeys=KNOWN,
    )

    forged = disclosure("student_eligibility", True)
    case(
        "sdjwt-forged-disclosure", INVALID, "sdjwt-forged-disclosure.sdjwt", present(jwt, [forged]),
        {
            "verdict": "rejected", "format": "dc+sd-jwt", "claimCount": 0,
            "checks": {"issuer_signature": [P, "SIGNATURE_VALID"], "disclosed_claims_integrity": [F, "UNREFERENCED_DISCLOSURE"]},
        },
        knownKeys=KNOWN,
    )

    case(
        "sdjwt-duplicate-disclosure", INVALID, "sdjwt-duplicate-disclosure.sdjwt",
        present(jwt, [d["full_name"], d["full_name"]]),
        {
            "verdict": "rejected", "format": "dc+sd-jwt", "claimCount": 0,
            "checks": {"disclosed_claims_integrity": [F, "DUPLICATE_DISCLOSURE"]},
        },
        knownKeys=KNOWN,
    )

    dup_jwt2, dup_d2 = student_sd_jwt(sd_claims={"student_eligibility": True})
    repeated = digest(dup_d2["student_eligibility"])
    dup_jwt3 = jws(
        {"alg": "ES256", "typ": "dc+sd-jwt", "kid": ISSUER_KID},
        j({"iss": ISSUER, "vct": VCT, "exp": ts(EXPIRES), "_sd": [repeated], "nested": {"_sd": [repeated]}}),
        ISSUER_EC,
    )
    case(
        "sdjwt-duplicate-digest", INVALID, "sdjwt-duplicate-digest.sdjwt",
        present(dup_jwt3, [dup_d2["student_eligibility"]]),
        {
            "verdict": "rejected", "format": "dc+sd-jwt", "claimCount": 0,
            "checks": {"issuer_signature": [P, "SIGNATURE_VALID"], "disclosed_claims_integrity": [F, "DUPLICATE_DIGEST"]},
        },
        knownKeys=KNOWN,
    )

    conflict = disclosure("institution", "Evil University")
    conflict_jwt, _ = student_sd_jwt(extra_sd_digests=[digest(conflict)])
    case(
        "sdjwt-disclosure-overwrites-claim", INVALID, "sdjwt-disclosure-overwrites-claim.sdjwt",
        present(conflict_jwt, [conflict]),
        {
            "verdict": "rejected", "format": "dc+sd-jwt", "claimCount": 0,
            "checks": {"issuer_signature": [P, "SIGNATURE_VALID"], "disclosed_claims_integrity": [F, "DISCLOSURE_CLAIM_CONFLICT"]},
        },
        knownKeys=KNOWN,
    )

    sd_exp = disclosure("exp", ts(EXPIRES))
    sd_exp_jwt, _ = student_sd_jwt(payload_extra={"exp": None}, extra_sd_digests=[digest(sd_exp)])
    case(
        "sdjwt-selectively-disclosed-exp", INVALID, "sdjwt-selectively-disclosed-exp.sdjwt",
        present(sd_exp_jwt, [sd_exp]),
        {
            "verdict": "rejected", "format": "dc+sd-jwt", "claimCount": 0,
            "checks": {"disclosed_claims_integrity": [F, "DISCLOSURE_FORBIDDEN_CLAIM"]},
        },
        knownKeys=KNOWN,
    )

    expired_jwt, expired_d = student_sd_jwt(payload_extra={"exp": ts("2026-09-30T23:59:59Z")})
    case(
        "sdjwt-expired", INVALID, "sdjwt-expired.sdjwt", present(expired_jwt, [expired_d["student_eligibility"]]),
        {
            "verdict": "rejected", "format": "dc+sd-jwt", "claimIntegrity": "verified",
            "checks": {"issuer_signature": [P, "SIGNATURE_VALID"], "time_validity": [F, "EXPIRED"]},
        },
        knownKeys=KNOWN,
    )

    future_jwt, future_d = student_sd_jwt(payload_extra={"nbf": ts("2027-01-01T00:00:00Z")})
    case(
        "sdjwt-not-yet-valid", INVALID, "sdjwt-not-yet-valid.sdjwt", present(future_jwt, [future_d["student_eligibility"]]),
        {"verdict": "rejected", "format": "dc+sd-jwt", "checks": {"time_validity": [F, "NOT_YET_VALID"]}},
        knownKeys=KNOWN,
    )

    none_jwt, none_d = student_sd_jwt(alg="none", sign_with=None)
    case(
        "sdjwt-alg-none", INVALID, "sdjwt-alg-none.sdjwt", present(none_jwt, [none_d["student_eligibility"]]),
        {
            "verdict": "rejected", "format": "dc+sd-jwt", "claimIntegrity": "failed",
            "checks": {"issuer_signature": [F, "ALGORITHM_NOT_ALLOWED"], "disclosed_claims_integrity": [F, "SIGNATURE_INVALID"]},
        },
        knownKeys=KNOWN,
    )

    es512_jwt, es512_d = student_sd_jwt(alg="ES512")
    case(
        "sdjwt-unsupported-algorithm", INVALID, "sdjwt-unsupported-algorithm.sdjwt",
        present(es512_jwt, [es512_d["student_eligibility"]]),
        {
            "verdict": "unsupported", "format": "dc+sd-jwt", "claimCount": 0,
            "checks": {"format": [P, "FORMAT_RECOGNIZED"], "issuer_signature": [U, "ALGORITHM_UNSUPPORTED"]},
        },
        knownKeys=KNOWN,
    )

    # A definite failure outranks "cannot be checked".
    es512_old_jwt, es512_old_d = student_sd_jwt(alg="ES512", payload_extra={"exp": ts("2026-09-30T23:59:59Z")})
    case(
        "sdjwt-unsupported-algorithm-and-expired", INVALID, "sdjwt-unsupported-algorithm-and-expired.sdjwt",
        present(es512_old_jwt, [es512_old_d["student_eligibility"]]),
        {
            "verdict": "rejected", "format": "dc+sd-jwt", "claimIntegrity": "unverified",
            "checks": {"issuer_signature": [U, "ALGORITHM_UNSUPPORTED"], "time_validity": [F, "EXPIRED"]},
        },
        knownKeys=KNOWN,
    )

    legacy_jwt, legacy_d = student_sd_jwt(typ="vc+sd-jwt")
    case(
        "sdjwt-legacy-typ", INVALID, "sdjwt-legacy-typ.sdjwt", present(legacy_jwt, [legacy_d["student_eligibility"]]),
        {"verdict": "unsupported", "claimCount": 0, "checks": {"format": [U, "UNSUPPORTED_LEGACY_VC_SD_JWT"], "issuer_signature": [NR, "NOT_EVALUATED"]}},
        knownKeys=KNOWN,
    )

    dup_header = b64u(b'{"alg":"ES256","typ":"dc+sd-jwt","alg":"none"}')
    case(
        "sdjwt-duplicate-header-member", INVALID, "sdjwt-duplicate-header-member.sdjwt",
        present(f"{dup_header}.{body}.{sig}", disclosed),
        {"verdict": "rejected", "claimCount": 0, "checks": {"format": [F, "JSON_DUPLICATE_KEY"]}},
        knownKeys=KNOWN,
    )

    crit_jwt, crit_d = student_sd_jwt(header_extra={"crit": ["exp"], "exp": 1})
    case(
        "sdjwt-critical-header", INVALID, "sdjwt-critical-header.sdjwt", present(crit_jwt, [crit_d["student_eligibility"]]),
        {"verdict": "unsupported", "claimCount": 0, "checks": {"format": [U, "UNSUPPORTED_CRITICAL_HEADER"]}},
        knownKeys=KNOWN,
    )

    presented = present(jwt, disclosed)
    case(
        "sdjwt-key-binding-wrong-key", INVALID, "sdjwt-key-binding-wrong-key.sdjwt", with_kb(presented, key=OTHER_EC),
        {"verdict": "rejected", "format": "dc+sd-jwt", "checks": {"issuer_signature": [P, "SIGNATURE_VALID"], "holder_binding": [F, "HOLDER_PROOF_INVALID"], "presentation_binding": [NR, "NOT_EVALUATED"]}},
        knownKeys=KNOWN,
    )
    # A Key Binding JWT made for a different selection of disclosures.
    other_presentation = present(jwt, [d["student_eligibility"]])
    replayed_kb = with_kb(other_presentation).split("~")[-1]
    case(
        "sdjwt-key-binding-other-presentation", INVALID, "sdjwt-key-binding-other-presentation.sdjwt",
        presented + replayed_kb,
        {"verdict": "rejected", "format": "dc+sd-jwt", "checks": {"issuer_signature": [P, "SIGNATURE_VALID"], "holder_binding": [F, "SD_HASH_MISMATCH"]}},
        knownKeys=KNOWN,
    )

    # ---------------- mdoc ----------------
    mdoc_checks = {
        "format": [P, "FORMAT_RECOGNIZED"],
        "issuer_signature": [P, "SIGNATURE_VALID"],
        "disclosed_claims_integrity": [P, "DIGESTS_VALID"],
        "time_validity": [P, "WITHIN_VALIDITY"],
        "issuer_trust": [NR, "TRUST_NOT_EVALUATED"],
        "credential_status": [NA, "STATUS_NOT_PROVIDED"],
        "presentation_binding": [NA, "NO_PRESENTATION"],
        "holder_binding": [U, "HOLDER_PROOF_NOT_PRESENTED"],
        "profile_match": [NA, "PROFILE_NOT_EVALUATED"],
        "human_check": [NA, "HUMAN_CHECK_NOT_REQUESTED"],
    }
    mdoc_expect = {
        "verdict": "inspected",
        "format": "mso_mdoc",
        "credentialTypes": [DOC_TYPE],
        "keySource": "embedded_certificate",
        "issuerNameSource": "unvalidated_certificate",
        "checks": mdoc_checks,
        "claims": {
            f"{NAMESPACE}/institution": "Example University",
            f"{NAMESPACE}/student_eligibility": True,
            f"{NAMESPACE}/full_name": "山田 花子",
            f"{NAMESPACE}/valid_until": "2027-03-31",
        },
        "claimIntegrity": "verified",
    }
    issuer_signed = mdoc_issuer_signed()
    case("mdoc-student-id-issuer-signed", FIXTURES, "student-id-issuer-signed.cbor", cbor(issuer_signed), mdoc_expect)
    case("mdoc-student-id-device-response", FIXTURES, "student-id-device-response.cbor", cbor(device_response(issuer_signed)), mdoc_expect)
    case("mdoc-student-id-base64url", FIXTURES, "student-id-issuer-signed.b64u.txt", b64u(cbor(issuer_signed)), mdoc_expect)
    case(
        "mdoc-two-documents", FIXTURES, "two-documents-device-response.cbor", cbor(device_response(issuer_signed, count=2)),
        {"verdict": "inspected", "format": "mso_mdoc", "embedded": 2, "claimCount": 0, "checks": {"format": [P, "FORMAT_RECOGNIZED"], "issuer_signature": [NA, "SEE_EMBEDDED_CREDENTIALS"]}},
    )

    case(
        "mdoc-tampered-element", INVALID, "mdoc-tampered-element.cbor", cbor(mdoc_issuer_signed(tamper_element=True)),
        {"verdict": "rejected", "format": "mso_mdoc", "claimCount": 0, "checks": {"issuer_signature": [P, "SIGNATURE_VALID"], "disclosed_claims_integrity": [F, "DIGEST_MISMATCH"]}},
    )
    case(
        "mdoc-tampered-signature", INVALID, "mdoc-tampered-signature.cbor", cbor(mdoc_issuer_signed(tamper_signature=True)),
        {"verdict": "rejected", "format": "mso_mdoc", "claimIntegrity": "failed", "checks": {"issuer_signature": [F, "SIGNATURE_INVALID"], "disclosed_claims_integrity": [F, "SIGNATURE_INVALID"]}},
    )
    case(
        "mdoc-signed-by-other-key", INVALID, "mdoc-signed-by-other-key.cbor", cbor(mdoc_issuer_signed(sign_with=OTHER_EC)),
        {"verdict": "rejected", "format": "mso_mdoc", "claimIntegrity": "failed", "checks": {"issuer_signature": [F, "SIGNATURE_INVALID"]}},
    )
    case(
        "mdoc-expired", INVALID, "mdoc-expired.cbor", cbor(mdoc_issuer_signed(valid_until="2026-09-30T23:59:59Z")),
        {"verdict": "rejected", "format": "mso_mdoc", "claimIntegrity": "verified", "checks": {"issuer_signature": [P, "SIGNATURE_VALID"], "time_validity": [F, "EXPIRED"]}},
    )
    case(
        "mdoc-doctype-mismatch", INVALID, "mdoc-doctype-mismatch.cbor",
        cbor(device_response(issuer_signed, doc_type="org.iso.18013.5.1.mDL")),
        {"verdict": "rejected", "format": "mso_mdoc", "claimCount": 0, "checks": {"issuer_signature": [P, "SIGNATURE_VALID"], "disclosed_claims_integrity": [F, "DOCTYPE_MISMATCH"]}},
    )
    duplicate_key = cbor_head(5, 3) + cbor("version") + cbor("1.0") + cbor("version") + cbor("1.0") + cbor("documents") + cbor([])
    case(
        "mdoc-duplicate-map-key", INVALID, "mdoc-duplicate-map-key.cbor", duplicate_key,
        {"verdict": "rejected", "claimCount": 0, "checks": {"format": [F, "CBOR_DUPLICATE_KEY"]}},
    )
    case(
        "mdoc-truncated", INVALID, "mdoc-truncated.cbor", cbor(issuer_signed)[:-40],
        {"verdict": "rejected", "claimCount": 0, "checks": {"format": [F, "MALFORMED_CBOR"]}},
    )

    # Certificate chains.
    trusted = dict(mdoc_expect, keySource="trusted_certificate", issuerNameSource="validated_certificate")
    case(
        "mdoc-chain-trusted", FIXTURES, "student-id-signer-chain.cbor", cbor(mdoc_issuer_signed(x5chain=SIGNER_CERT)),
        trusted, trustRoots=["keys/root-ca.der"],
    )
    again("mdoc-chain-no-trust-anchor", "fixtures/student-id-signer-chain.cbor", "binary", mdoc_expect)
    # A root with the right name and another key does not anchor the chain,
    # and with trust anchors configured an unanchored chain establishes nothing.
    unanchored = dict(
        mdoc_expect, claimIntegrity="unverified",
        checks=dict(mdoc_checks, issuer_signature=[U, "CERTIFICATE_NOT_ANCHORED"], disclosed_claims_integrity=[U, "INTEGRITY_REQUIRES_SIGNATURE"]),
    )
    again(
        "mdoc-chain-impostor-root", "fixtures/student-id-signer-chain.cbor", "binary", unanchored,
        trustRoots=["keys/impostor-root-ca.der"],
    )
    # The signer certificate itself, pinned.
    again(
        "mdoc-signer-certificate-pinned", "fixtures/student-id-issuer-signed.cbor", "binary", trusted,
        trustRoots=["keys/issuer-es256-cert.der"],
    )
    # A certificate issued by the document signer, which is not a CA: the
    # signatures all verify, the path is still invalid.
    case(
        "mdoc-chain-issued-by-non-ca", INVALID, "mdoc-chain-issued-by-non-ca.cbor",
        cbor(mdoc_issuer_signed(sign_with=OTHER_EC, x5chain=[ISSUED_BY_NON_CA_CERT, SIGNER_CERT])),
        {
            "verdict": "rejected", "format": "mso_mdoc", "keySource": None, "claimIntegrity": "failed",
            "checks": {"issuer_signature": [F, "CERTIFICATE_CHAIN_INVALID"], "disclosed_claims_integrity": [F, "SIGNATURE_INVALID"]},
        },
        trustRoots=["keys/root-ca.der"],
    )
    # Without a trust anchor nothing is validated, and the report says so.
    again(
        "mdoc-chain-issued-by-non-ca-no-trust-anchor", "invalid/mdoc-chain-issued-by-non-ca.cbor", "binary",
        dict(mdoc_expect, keySource="embedded_certificate"),
    )

    # A renewed root: the expired certificate and its successor share a name
    # and a key. Either order of the anchors gives the same answer.
    chain_file = "fixtures/student-id-signer-chain.cbor"
    again(
        "mdoc-chain-expired-root", chain_file, "binary",
        {
            "verdict": "rejected", "format": "mso_mdoc", "keySource": None, "claimIntegrity": "failed",
            "checks": {"issuer_signature": [F, "CERTIFICATE_EXPIRED"]},
        },
        trustRoots=["keys/root-ca-expired.der"],
    )
    again(
        "mdoc-chain-renewed-root-expired-first", chain_file, "binary", trusted,
        trustRoots=["keys/root-ca-expired.der", "keys/root-ca.der"],
    )
    again(
        "mdoc-chain-renewed-root-expired-last", chain_file, "binary", trusted,
        trustRoots=["keys/root-ca.der", "keys/root-ca-expired.der"],
    )
    # Three levels.
    case(
        "mdoc-chain-via-intermediate", FIXTURES, "student-id-intermediate-chain.cbor",
        cbor(mdoc_issuer_signed(x5chain=[SIGNER_UNDER_INTERMEDIATE_CERT, INTERMEDIATE_CERT])),
        trusted, trustRoots=["keys/root-ca-2.der"],
    )
    again(
        "mdoc-chain-intermediate-pinned", "fixtures/student-id-intermediate-chain.cbor", "binary", trusted,
        trustRoots=["keys/intermediate-ca.der"],
    )
    # The leaf alone does not reach the root: the intermediate is missing.
    case(
        "mdoc-chain-missing-intermediate", FIXTURES, "student-id-missing-intermediate.cbor",
        cbor(mdoc_issuer_signed(x5chain=SIGNER_UNDER_INTERMEDIATE_CERT)), unanchored, trustRoots=["keys/root-ca-2.der"],
    )
    # ROOT_CERT allows no intermediate CA below it (pathLenConstraint 0).
    case(
        "mdoc-chain-path-length-exceeded", INVALID, "mdoc-chain-path-length-exceeded.cbor",
        cbor(mdoc_issuer_signed(x5chain=[SIGNER_UNDER_INTERMEDIATE_CERT, INTERMEDIATE_UNDER_ROOT1_CERT])),
        {
            "verdict": "rejected", "format": "mso_mdoc", "keySource": None, "claimIntegrity": "failed",
            "checks": {"issuer_signature": [F, "CERTIFICATE_CHAIN_INVALID"]},
        },
        trustRoots=["keys/root-ca.der"],
    )

    # Device authentication.
    (FIXTURES / "session-transcript.cbor").write_bytes(SESSION)
    (FIXTURES / "session-transcript-other.cbor").write_bytes(OTHER_SESSION)
    session = {"sessionTranscript": "fixtures/session-transcript.cbor"}
    device = lambda holder, binding, verdict="inspected": dict(  # noqa: E731
        mdoc_expect, verdict=verdict, checks=dict(mdoc_checks, holder_binding=holder, presentation_binding=binding),
    )
    case(
        "mdoc-device-auth", FIXTURES, "student-id-device-auth.cbor",
        cbor(device_response(issuer_signed, device=device_signed())),
        device([P, "HOLDER_PROOF_VALID"], [P, "PRESENTATION_BINDING_VALID"]), presentation=session,
    )
    again(
        "mdoc-device-auth-no-session", "fixtures/student-id-device-auth.cbor", "binary",
        device([U, "DEVICE_AUTH_NOT_VERIFIED"], [U, "PRESENTATION_CONTEXT_REQUIRED"]),
    )
    again(
        "mdoc-device-auth-other-session", "fixtures/student-id-device-auth.cbor", "binary",
        device([F, "HOLDER_PROOF_INVALID"], [F, "HOLDER_PROOF_INVALID"], "rejected"),
        presentation={"sessionTranscript": "fixtures/session-transcript-other.cbor"},
    )
    case(
        "mdoc-device-auth-wrong-key", INVALID, "mdoc-device-auth-wrong-key.cbor",
        cbor(device_response(issuer_signed, device=device_signed(key=OTHER_EC))),
        device([F, "HOLDER_PROOF_INVALID"], [F, "HOLDER_PROOF_INVALID"], "rejected"), presentation=session,
    )
    # The device key is vouched for by the issuer signature; without it the proof establishes nothing.
    case(
        "mdoc-device-auth-issuer-signature-invalid", INVALID, "mdoc-device-auth-issuer-signature-invalid.cbor",
        cbor(device_response(mdoc_issuer_signed(tamper_signature=True), device=device_signed())),
        {
            "verdict": "rejected", "format": "mso_mdoc", "claimIntegrity": "failed",
            "checks": {
                "issuer_signature": [F, "SIGNATURE_INVALID"],
                "holder_binding": [U, "HOLDER_KEY_NOT_AUTHENTICATED"],
                "presentation_binding": [U, "PRESENTATION_CONTEXT_REQUIRED"],
            },
        },
        presentation=session,
    )
    # The device key is vouched for by an issuer certificate that no trust anchor backs.
    again(
        "mdoc-device-auth-unanchored-issuer", "fixtures/student-id-device-auth.cbor", "binary",
        dict(
            mdoc_expect, claimIntegrity="unverified",
            checks=dict(
                mdoc_checks, issuer_signature=[U, "CERTIFICATE_NOT_ANCHORED"], disclosed_claims_integrity=[U, "INTEGRITY_REQUIRES_SIGNATURE"],
                holder_binding=[U, "HOLDER_KEY_NOT_AUTHENTICATED"], presentation_binding=[U, "PRESENTATION_CONTEXT_REQUIRED"],
            ),
        ),
        presentation=session, trustRoots=["keys/root-ca.der"],
    )
    case(
        "mdoc-device-mac", FIXTURES, "student-id-device-mac.cbor",
        cbor(device_response(issuer_signed, device=device_signed(mac=True))),
        device([U, "DEVICE_MAC_NOT_SUPPORTED"], [U, "PRESENTATION_CONTEXT_REQUIRED"]), presentation=session,
    )

    # ---------------- W3C VC 1.1 JWT ----------------
    w3c_checks = {
        "format": [P, "FORMAT_RECOGNIZED"],
        "issuer_signature": [P, "SIGNATURE_VALID"],
        "disclosed_claims_integrity": [P, "CLAIMS_COVERED_BY_SIGNATURE"],
        "time_validity": [P, "WITHIN_VALIDITY"],
        "issuer_trust": [NR, "TRUST_NOT_EVALUATED"],
        "credential_status": [NA, "STATUS_NOT_PROVIDED"],
        "presentation_binding": [NA, "NO_PRESENTATION"],
        "holder_binding": [NA, "NO_HOLDER_BINDING"],
        "profile_match": [NA, "PROFILE_NOT_EVALUATED"],
        "human_check": [NA, "HUMAN_CHECK_NOT_REQUESTED"],
    }
    w3c_claims = {
        "credentialSubject.institution": "Example University",
        "credentialSubject.studentEligibility": True,
        "credentialSubject.fullName": "山田 花子",
    }
    good_vc11 = vc11()
    case(
        "jwtvc11-student-id", FIXTURES, "student-id-vc11.jwt", good_vc11,
        {"verdict": "inspected", "format": "jwt_vc_json", "issuerId": ISSUER_DID_KEY, "keySource": "did_key", "checks": w3c_checks, "claims": w3c_claims, "claimIntegrity": "verified"},
    )
    h, p, s = good_vc11.split(".")
    tampered_payload = b64u(j(vc11_payload(vc=dict(vc11_payload()["vc"], credentialSubject=dict(SUBJECT, institution="Evil University")))))
    case(
        "jwtvc11-tampered-payload", INVALID, "jwtvc11-tampered-payload.jwt", f"{h}.{tampered_payload}.{s}",
        {"verdict": "rejected", "format": "jwt_vc_json", "claimIntegrity": "failed", "checks": {"issuer_signature": [F, "SIGNATURE_INVALID"], "disclosed_claims_integrity": [F, "SIGNATURE_INVALID"]}},
    )
    # Signed with the issuer's key but claiming to come from someone else.
    case(
        "jwtvc11-key-not-bound-to-issuer", INVALID, "jwtvc11-key-not-bound-to-issuer.jwt", vc11(iss="did:web:registrar.example.edu"),
        {"verdict": "inspected", "format": "jwt_vc_json", "claimIntegrity": "unverified", "checks": {"issuer_signature": [U, "SIGNATURE_VALID_KEY_NOT_BOUND_TO_ISSUER"], "disclosed_claims_integrity": [U, "INTEGRITY_REQUIRES_SIGNATURE"]}},
    )
    case(
        "jwt-not-a-credential", INVALID, "jwt-not-a-credential.jwt",
        jws({"alg": "ES256", "typ": "JWT"}, j({"iss": ISSUER, "sub": "user", "exp": ts(EXPIRES)}), ISSUER_EC),
        {"verdict": "unsupported", "claimCount": 0, "checks": {"format": [U, "JWT_NOT_A_CREDENTIAL"]}},
    )

    # A token that announces another purpose must not be read as a credential
    # just because it carries a "vc" claim.
    case(
        "jwt-vc-claim-with-foreign-typ", INVALID, "jwt-vc-claim-with-foreign-typ.jwt",
        jws({"alg": "EdDSA", "typ": "at+jwt", "kid": ISSUER_DID_KEY_URL}, j(vc11_payload()), ISSUER_ED),
        {"verdict": "unsupported", "claimCount": 0, "checks": {"format": [U, "UNSUPPORTED_TYP"]}},
    )

    # ---------------- W3C VC 2.0 JOSE ----------------
    case(
        "vcjose20-student-id", FIXTURES, "student-id-vc20.jwt", vc20(),
        {"verdict": "inspected", "format": "vc+jwt", "issuerId": ISSUER_DID_JWK, "keySource": "did_jwk", "checks": w3c_checks, "claims": w3c_claims, "claimIntegrity": "verified"},
    )
    case(
        "vcjose20-issuer-mismatch", INVALID, "vcjose20-issuer-mismatch.jwt", vc20(iss="did:web:registrar.example.edu"),
        {"verdict": "rejected", "claimCount": 0, "checks": {"format": [F, "ISSUER_MISMATCH"]}},
    )
    case(
        "vcjose20-expired", INVALID, "vcjose20-expired.jwt", vc20(validUntil="2026-09-30T23:59:59Z"),
        {"verdict": "rejected", "format": "vc+jwt", "checks": {"issuer_signature": [P, "SIGNATURE_VALID"], "time_validity": [F, "EXPIRED"]}},
    )

    # ---------------- Data Integrity ----------------
    di = di_credential()
    case(
        "di-student-id", FIXTURES, "student-id-di.json", json.dumps(di, indent=2, ensure_ascii=False),
        {"verdict": "inspected", "format": "ldp_vc", "issuerId": ISSUER_DID_KEY, "keySource": "did_key", "checks": w3c_checks, "claims": w3c_claims, "claimIntegrity": "verified"},
    )
    tampered_di = json.loads(json.dumps(di))
    tampered_di["credentialSubject"]["institution"] = "Evil University"
    case(
        "di-tampered-claim", INVALID, "di-tampered-claim.json", json.dumps(tampered_di, indent=2, ensure_ascii=False),
        {"verdict": "rejected", "format": "ldp_vc", "claimIntegrity": "failed", "checks": {"issuer_signature": [F, "SIGNATURE_INVALID"], "disclosed_claims_integrity": [F, "SIGNATURE_INVALID"]}},
    )
    no_proof = {k: v for k, v in di.items() if k != "proof"}
    case(
        "di-no-proof", INVALID, "di-no-proof.json", json.dumps(no_proof, indent=2, ensure_ascii=False),
        {"verdict": "rejected", "format": "ldp_vc", "claimIntegrity": "failed", "checks": {"issuer_signature": [F, "SIGNATURE_MISSING"], "disclosed_claims_integrity": [F, "SIGNATURE_MISSING"]}},
    )
    case(
        "di-unsupported-cryptosuite", INVALID, "di-unsupported-cryptosuite.json",
        json.dumps(di_credential("eddsa-rdfc-2022"), indent=2, ensure_ascii=False),
        {"verdict": "unsupported", "claimCount": 0, "checks": {"format": [U, "UNSUPPORTED_CRYPTOSUITE"]}},
    )
    wrong_purpose = json.loads(json.dumps(di))
    wrong_purpose["proof"]["proofPurpose"] = "authentication"
    case(
        "di-wrong-proof-purpose", INVALID, "di-wrong-proof-purpose.json", json.dumps(wrong_purpose, indent=2, ensure_ascii=False),
        {"verdict": "rejected", "format": "ldp_vc", "checks": {"issuer_signature": [F, "PROOF_PURPOSE_MISMATCH"]}},
    )
    duplicate_member = json.dumps(di, ensure_ascii=False).replace('"credentialSubject":', '"issuer":"did:web:evil.example","credentialSubject":', 1)
    case(
        "di-duplicate-member", INVALID, "di-duplicate-member.json", duplicate_member,
        {"verdict": "rejected", "claimCount": 0, "checks": {"format": [F, "JSON_DUPLICATE_KEY"]}},
    )

    # JCS serializes numbers as doubles, so 2^53 and 2^53 + 1 canonicalize to the
    # same bytes. The proof below was made over 2^53; the file says 2^53 + 1.
    signed_safe = json.dumps(di_credential(subject=dict(SUBJECT, enrollmentNumber=9007199254740992)), indent=2, ensure_ascii=False)
    assert signed_safe.count("9007199254740992") == 1
    case(
        "di-integer-beyond-double-precision", INVALID, "di-integer-beyond-double-precision.json",
        signed_safe.replace("9007199254740992", "9007199254740993"),
        {"verdict": "rejected", "format": "ldp_vc", "claimIntegrity": "failed", "checks": {"issuer_signature": [F, "MALFORMED_PROOF"]}},
    )

    # ---------------- presentations ----------------
    case(
        "jwtvp11-student-presentation", FIXTURES, "student-presentation-vp11.jwt", vp11([good_vc11, di]),
        {
            "verdict": "inspected", "format": "jwt_vp_json", "embedded": 2, "claimCount": 0,
            "embeddedFormats": ["jwt_vc_json", "ldp_vc"],
            "embeddedIssuerSignature": [[P, "SIGNATURE_VALID"], [P, "SIGNATURE_VALID"]],
            "checks": {
                "format": [P, "FORMAT_RECOGNIZED"],
                "issuer_signature": [NA, "SEE_EMBEDDED_CREDENTIALS"],
                "time_validity": [P, "WITHIN_VALIDITY"],
                "holder_binding": [P, "HOLDER_PROOF_VALID"],
                "presentation_binding": [U, "PRESENTATION_CONTEXT_REQUIRED"],
            },
        },
    )
    vp_checks = lambda binding: {  # noqa: E731
        "holder_binding": [P, "HOLDER_PROOF_VALID"], "presentation_binding": binding,
    }
    vp_file = "fixtures/student-presentation-vp11.jwt"
    again(
        "jwtvp11-expected-session", vp_file, "text",
        {"verdict": "inspected", "format": "jwt_vp_json", "embedded": 2, "checks": vp_checks([P, "PRESENTATION_BINDING_VALID"])},
        presentation={"nonce": "n-0S6_WzA2Mj", "audience": "https://verifier.example.org"},
    )
    again(
        "jwtvp11-wrong-nonce", vp_file, "text",
        {"verdict": "rejected", "format": "jwt_vp_json", "embedded": 2, "checks": vp_checks([F, "NONCE_MISMATCH"])},
        presentation={"nonce": "a-nonce-from-another-session", "audience": "https://verifier.example.org"},
    )
    # A presentation signed with a certified key.
    x5c_vp = vp11(
        [good_vc11], key=ISSUER_EC, iss="https://wallet.example.org",
        header={"alg": "ES256", "typ": "JWT", "x5c": [base64.b64encode(SIGNER_CERT).decode()]},
    )
    case(
        "jwtvp11-x5c-trusted", FIXTURES, "student-presentation-vp11-x5c.jwt", x5c_vp,
        {"verdict": "inspected", "format": "jwt_vp_json", "embedded": 1, "keySource": "trusted_certificate", "checks": vp_checks([U, "PRESENTATION_CONTEXT_REQUIRED"])},
        trustRoots=["keys/root-ca.der"],
    )
    again(
        "jwtvp11-x5c-unanchored", "fixtures/student-presentation-vp11-x5c.jwt", "text",
        {
            "verdict": "inspected", "format": "jwt_vp_json", "embedded": 1, "keySource": "embedded_certificate",
            "checks": {"holder_binding": [U, "CERTIFICATE_NOT_ANCHORED"], "presentation_binding": [NR, "NOT_EVALUATED"]},
        },
        trustRoots=["keys/impostor-root-ca.der"],
    )
    again(
        "jwtvp11-x5c-expired-root", "fixtures/student-presentation-vp11-x5c.jwt", "text",
        {
            "verdict": "rejected", "format": "jwt_vp_json", "embedded": 1, "keySource": None,
            "checks": {"holder_binding": [F, "CERTIFICATE_EXPIRED"], "presentation_binding": [NR, "NOT_EVALUATED"]},
        },
        trustRoots=["keys/root-ca-expired.der"],
    )
    # An embedded SD-JWT VC with its own key binding: the session values of
    # the outer presentation are not applied to it.
    case(
        "jwtvp11-embedded-key-binding", FIXTURES, "student-presentation-vp11-sdjwt.jwt",
        vp11([with_kb(present(jwt, disclosed))]),
        {"verdict": "inspected", "format": "jwt_vp_json", "embedded": 1, "embeddedFormats": ["dc+sd-jwt"], "checks": vp_checks([P, "PRESENTATION_BINDING_VALID"])},
        knownKeys=KNOWN, presentation={"nonce": "n-0S6_WzA2Mj", "audience": "https://verifier.example.org"},
    )

    # Presentations used to exercise "every credential inside" rules.
    plain_sd = present(jwt, disclosed)
    several = lambda formats: {  # noqa: E731
        "verdict": "inspected", "format": "jwt_vp_json", "embedded": len(formats), "embeddedFormats": formats,
        "checks": vp_checks([U, "PRESENTATION_CONTEXT_REQUIRED"]),
    }
    case(
        "jwtvp11-two-sdjwt", FIXTURES, "student-presentation-vp11-two-sdjwt.jwt",
        vp11([with_kb(plain_sd), plain_sd]), several(["dc+sd-jwt", "dc+sd-jwt"]), knownKeys=KNOWN,
    )
    case(
        "jwtvp11-sdjwt-then-di", FIXTURES, "student-presentation-vp11-sdjwt-di.jwt",
        vp11([plain_sd, di]), several(["dc+sd-jwt", "ldp_vc"]), knownKeys=KNOWN,
    )
    case(
        "jwtvp11-di-then-sdjwt", FIXTURES, "student-presentation-vp11-di-sdjwt.jwt",
        vp11([di, plain_sd]), several(["ldp_vc", "dc+sd-jwt"]), knownKeys=KNOWN,
    )
    case("jwtvp11-no-credentials", FIXTURES, "student-presentation-vp11-empty.jwt", vp11([]), several([]))

    # Data Integrity presentations: challenge and domain.
    di_vp = json.dumps(di_presentation([di]), indent=2, ensure_ascii=False)
    di_vp_expect = lambda binding, verdict="inspected": {  # noqa: E731
        "verdict": verdict, "format": "ldp_vp", "embedded": 1, "embeddedFormats": ["ldp_vc"], "keySource": "did_key",
        "embeddedIssuerSignature": [[P, "SIGNATURE_VALID"]], "checks": vp_checks(binding),
    }
    case("divp-student-presentation", FIXTURES, "student-presentation-di.json", di_vp, di_vp_expect([U, "PRESENTATION_CONTEXT_REQUIRED"]))
    di_vp_file = "fixtures/student-presentation-di.json"
    again(
        "divp-expected-session", di_vp_file, "text", di_vp_expect([P, "PRESENTATION_BINDING_VALID"]),
        presentation={"nonce": "n-0S6_WzA2Mj", "audience": "https://verifier.example.org", "maxAge": 300},
    )
    again(
        "divp-wrong-challenge", di_vp_file, "text", di_vp_expect([F, "NONCE_MISMATCH"], "rejected"),
        presentation={"nonce": "a-nonce-from-another-session", "audience": "https://verifier.example.org"},
    )
    again(
        "divp-wrong-domain", di_vp_file, "text", di_vp_expect([F, "AUDIENCE_MISMATCH"], "rejected"),
        presentation={"nonce": "n-0S6_WzA2Mj", "audience": "https://another-verifier.example"},
    )
    case(
        "divp-stale", INVALID, "divp-stale.json",
        json.dumps(di_presentation([di], created="2026-12-25T22:00:00Z"), indent=2, ensure_ascii=False),
        di_vp_expect([F, "PRESENTATION_PROOF_TIME_INVALID"], "rejected"), presentation={"maxAge": 300},
    )
    # A domain that is not a string or a list of strings states no audience.
    case(
        "divp-domain-mixed-types", INVALID, "divp-domain-mixed-types.json",
        json.dumps(di_presentation([di], domain=["https://verifier.example.org", 7]), indent=2, ensure_ascii=False),
        di_vp_expect([F, "AUDIENCE_MISMATCH"], "rejected"),
        presentation={"nonce": "n-0S6_WzA2Mj", "audience": "https://verifier.example.org"},
    )

    # A presentation that carries a forged credential is rejected as a whole.
    forged = good_vc11[:-3] + flip_last(good_vc11[-3:])
    case(
        "jwtvp11-forged-embedded-credential", INVALID, "jwtvp11-forged-embedded-credential.jwt", vp11([forged]),
        {
            "verdict": "rejected", "format": "jwt_vp_json", "embedded": 1,
            "embeddedIssuerSignature": [[F, "SIGNATURE_INVALID"]],
            "checks": {"holder_binding": [P, "HOLDER_PROOF_VALID"]},
        },
    )

    vp_h, vp_p, vp_s = vp11([good_vc11]).split(".")
    case(
        "jwtvp11-tampered-signature", INVALID, "jwtvp11-tampered-signature.jwt", f"{vp_h}.{vp_p}.{flip_last(vp_s)}",
        {"verdict": "rejected", "format": "jwt_vp_json", "embedded": 1, "checks": {"holder_binding": [F, "HOLDER_PROOF_INVALID"], "presentation_binding": [NR, "NOT_EVALUATED"]}},
    )

    case(
        "jwtvp11-holder-mismatch", INVALID, "jwtvp11-holder-mismatch.jwt",
        vp11([good_vc11], holder="did:web:someone-else.example"),
        {"verdict": "rejected", "claimCount": 0, "checks": {"format": [F, "HOLDER_MISMATCH"]}},
    )

    # ---------------- inputs that are not credentials ----------------
    case(
        "input-https-url", INVALID, "input-https-url.txt", "https://issuer.example.edu/credentials/123",
        {"verdict": "unsupported", "claimCount": 0, "checks": {"format": [U, "INPUT_IS_URL"]}},
    )
    case(
        "input-openid4vp-request", INVALID, "input-openid4vp-request.txt",
        "openid4vp://?client_id=x509_hash%3Aabc&request_uri=https%3A%2F%2Fverifier.example.org%2Frequest%2F1",
        {"verdict": "unsupported", "claimCount": 0, "checks": {"format": [U, "INPUT_IS_PRESENTATION_REQUEST"]}},
    )
    case(
        "input-compact-jwe", INVALID, "input-compact-jwe.txt",
        ".".join(b64u(x) for x in [b'{"alg":"ECDH-ES","enc":"A256GCM"}', b"", b"iv-iv-iv-iv-", b"ciphertext", b"tag-tag-tag-tag-"]).replace("..", ".AA."),
        {"verdict": "unsupported", "claimCount": 0, "checks": {"format": [U, "INPUT_IS_ENCRYPTED"]}},
    )
    case(
        "input-plain-text", INVALID, "input-plain-text.txt", "Student ID 12345 - Example University",
        {"verdict": "unsupported", "claimCount": 0, "checks": {"format": [U, "FORMAT_UNRECOGNIZED"]}},
    )

    import sys

    import verify_fixtures

    verify_fixtures.add(sys.modules[__name__])
    import openid4vp_fixtures

    openid4vp_fixtures.add(sys.modules[__name__])

    manifest = {
        "schema": 1,
        "description": "vchecklib fixture manifest. Every case states what any binding must report at the fixed time below.",
        "now": NOW,
        "nowUnix": ts(NOW),
        "cases": CASES,
        "trustPackErrors": PACK_ERRORS,
    }
    (ROOT / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    print(f"{len(CASES)} cases written; manifest at {ROOT / 'manifest.json'}")


if __name__ == "__main__":
    main()
