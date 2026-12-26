"""ECDH-ES + AES-GCM compact JWE, written for the fixtures only.

Independent of the SDK: AES and GCM are implemented here from FIPS 197 and
SP 800-38D, the key agreement is done by `openssl pkeyutl -derive`, and the
Concat KDF follows RFC 7518 section 4.6.2. Not constant time; test data only.
"""
import base64
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


# --------------------------------------------------------------------------
# AES (encryption direction only; GCM needs nothing else)

def _xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _gmul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a, b = _xtime(a), b >> 1
    return result


def _make_sbox() -> list[int]:
    # Multiplicative inverse in GF(2^8), then the affine transformation.
    inverse = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if _gmul(a, b) == 1:
                inverse[a] = b
                break
    box = []
    for value in inverse:
        result = 0x63
        for shift in range(5):
            result ^= ((value << shift) | (value >> (8 - shift))) & 0xFF
        box.append(result)
    return box


SBOX = _make_sbox()
assert SBOX[0x00] == 0x63 and SBOX[0x53] == 0xED


def _expand_key(key: bytes) -> list[list[int]]:
    words_in_key = len(key) // 4
    rounds = words_in_key + 6
    words = [list(key[4 * i:4 * i + 4]) for i in range(words_in_key)]
    rcon = 1
    for i in range(words_in_key, 4 * (rounds + 1)):
        word = list(words[i - 1])
        if i % words_in_key == 0:
            word = [SBOX[b] for b in word[1:] + word[:1]]
            word[0] ^= rcon
            rcon = _xtime(rcon)
        elif words_in_key > 6 and i % words_in_key == 4:
            word = [SBOX[b] for b in word]
        words.append([a ^ b for a, b in zip(words[i - words_in_key], word)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(rounds + 1)]


def aes_encrypt_block(key: bytes, block: bytes) -> bytes:
    round_keys = _expand_key(key)
    state = [a ^ b for a, b in zip(block, round_keys[0])]
    for number, round_key in enumerate(round_keys[1:], start=1):
        state = [SBOX[b] for b in state]
        # ShiftRows: the state is column-major, row r moves left by r.
        state = [state[(4 * (column + row) + row) % 16] for column in range(4) for row in range(4)]
        if number != len(round_keys) - 1:
            mixed = []
            for column in range(4):
                a = state[4 * column:4 * column + 4]
                mixed += [
                    _gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3],
                    a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3],
                    a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3),
                    _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2),
                ]
            state = mixed
        state = [a ^ b for a, b in zip(state, round_key)]
    return bytes(state)


# --------------------------------------------------------------------------
# GCM

def _ghash_multiply(x: int, y: int) -> int:
    z, v = 0, y
    for bit in range(127, -1, -1):
        if (x >> bit) & 1:
            z ^= v
        v = (v >> 1) ^ (0xE1 << 120) if v & 1 else v >> 1
    return z


def _ghash(h: int, aad: bytes, ciphertext: bytes) -> int:
    def padded(data: bytes) -> bytes:
        return data + b"\x00" * (-len(data) % 16)

    data = padded(aad) + padded(ciphertext) + (8 * len(aad)).to_bytes(8, "big") + (8 * len(ciphertext)).to_bytes(8, "big")
    y = 0
    for offset in range(0, len(data), 16):
        y = _ghash_multiply(y ^ int.from_bytes(data[offset:offset + 16], "big"), h)
    return y


def aes_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    assert len(iv) == 12 and len(key) in (16, 32)
    h = int.from_bytes(aes_encrypt_block(key, bytes(16)), "big")
    ciphertext = bytearray()
    for index in range(0, len(plaintext), 16):
        counter = iv + (2 + index // 16).to_bytes(4, "big")
        stream = aes_encrypt_block(key, counter)
        ciphertext += bytes(a ^ b for a, b in zip(plaintext[index:index + 16], stream))
    tag = _ghash(h, aad, bytes(ciphertext)) ^ int.from_bytes(aes_encrypt_block(key, iv + b"\x00\x00\x00\x01"), "big")
    return bytes(ciphertext), tag.to_bytes(16, "big")


def _self_test() -> None:
    # FIPS 197 Appendix C.1 and C.3.
    plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert aes_encrypt_block(bytes(range(16)), plain).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
    assert aes_encrypt_block(bytes(range(32)), plain).hex() == "8ea2b7ca516745bfeafc49904b496089"
    # The GCM specification, test case 4 (AES-128 with additional data).
    key = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
    text = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
    )
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    ciphertext, tag = aes_gcm_encrypt(key, bytes.fromhex("cafebabefacedbaddecaf888"), text, aad)
    assert ciphertext.hex().startswith("42831ec2217774244b7221b784d0d49c") and ciphertext.hex().endswith("3d58e091")
    assert tag.hex() == "5bc94fbc3221a5db94fae95ae7121a47"
    # RFC 7518 Appendix C.
    z = bytes([158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49, 110, 163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196])
    assert b64u(concat_kdf(z, "A128GCM", 16, b"Alice", b"Bob")) == "VqqN6vgjbSBcIijNcacQGg"


# --------------------------------------------------------------------------
# JOSE

def concat_kdf(z: bytes, algorithm: str, key_bytes: int, apu: bytes = b"", apv: bytes = b"") -> bytes:
    def field(data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + data

    other = field(algorithm.encode()) + field(apu) + field(apv) + (8 * key_bytes).to_bytes(4, "big")
    return hashlib.sha256((1).to_bytes(4, "big") + z + other).digest()[:key_bytes]


def thumbprint(jwk: dict) -> bytes:
    """RFC 7638, SHA-256, for an EC key."""
    canonical = json.dumps({k: jwk[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(canonical.encode()).digest()


def private_scalar(key: Path) -> bytes:
    """The private scalar of a P-256 key file."""
    der = subprocess.run(["openssl", "pkey", "-in", str(key), "-outform", "DER"], capture_output=True, check=True).stdout
    marker = b"\x02\x01\x01\x04\x20"  # ECPrivateKey: version 1, then the 32-byte key
    at = der.index(marker) + len(marker)
    return der[at:at + 32]


def ecdh(own_key: Path, peer_key: Path) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        peer = Path(tmp) / "peer.pem"
        peer.write_bytes(subprocess.run(["openssl", "pkey", "-in", str(peer_key), "-pubout"], capture_output=True, check=True).stdout)
        return subprocess.run(
            ["openssl", "pkeyutl", "-derive", "-inkey", str(own_key), "-peerkey", str(peer)], capture_output=True, check=True,
        ).stdout


def encrypt(
    payload: bytes, recipient_key: Path, ephemeral_key: Path, ephemeral_jwk: dict, enc: str = "A256GCM",
    kid: str | None = None, apu: bytes | None = None, apv: bytes | None = None, header_extra: dict | None = None,
) -> str:
    """A compact JWE to the public half of `recipient_key` (only that half is used)."""
    header = {"alg": "ECDH-ES", "enc": enc, "epk": {k: ephemeral_jwk[k] for k in ("kty", "crv", "x", "y")}}
    if kid is not None:
        header["kid"] = kid
    if apu is not None:
        header["apu"] = b64u(apu)
    if apv is not None:
        header["apv"] = b64u(apv)
    header.update(header_extra or {})
    protected = b64u(json.dumps(header, separators=(",", ":")).encode())
    key = concat_kdf(ecdh(ephemeral_key, recipient_key), enc, 16 if enc == "A128GCM" else 32, apu or b"", apv or b"")
    # Derived from the content so that regenerating gives the same file.
    iv = hashlib.sha256(b"iv" + protected.encode() + payload).digest()[:12]
    ciphertext, tag = aes_gcm_encrypt(key, iv, payload, protected.encode())
    return f"{protected}..{b64u(iv)}.{b64u(ciphertext)}.{b64u(tag)}"


_self_test()
