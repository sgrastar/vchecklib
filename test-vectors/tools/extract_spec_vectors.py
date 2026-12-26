#!/usr/bin/env python3
"""Extract published test vectors from the specification texts.

The vectors under test-vectors/spec/ are copied verbatim from the documents
named in each PROVENANCE.md. This script documents exactly how they were
obtained and lets anyone reproduce them:

    python3 extract_spec_vectors.py <dir-with-spec-texts> <test-vectors/spec>

Expected inputs in the first directory:
    rfc7515.txt rfc8037.txt rfc9901.txt   (https://www.rfc-editor.org/rfc/rfcNNNN.txt)
    vc-di-eddsa.html                      (https://www.w3.org/TR/vc-di-eddsa/)

Only the Python standard library is used.
"""
import base64
import html
import json
import re
import sys
from pathlib import Path

TOKEN_LINE = re.compile(r"[A-Za-z0-9_\-.~]+")


def rfc_text(path: Path) -> list[str]:
    text = path.read_text()
    # Drop page footers / form feeds / page headers of paginated RFCs.
    text = re.sub(r"\n+[^\n]*\[Page \d+\]\n\x0c\n?[^\n]*\n", "\n", text)
    return text.split("\n")


def b64url(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def section(lines: list[str], start_pat: str, end_pat: str) -> list[str]:
    """Lines of the body section whose heading matches start_pat (last match wins,
    so that table-of-contents entries are skipped)."""
    starts = [i for i, l in enumerate(lines) if re.match(start_pat, l)]
    start = starts[-1]
    for end in range(start + 1, len(lines)):
        if re.match(end_pat, lines[end]):
            return lines[start:end]
    return lines[start:]


def token_blocks(lines: list[str], allow_blank: bool = False) -> list[tuple[int, str]]:
    """Runs of indented lines made only of token characters, joined."""
    blocks, current, start = [], [], 0
    for i, line in enumerate(lines):
        s = line.strip()
        is_token = bool(s) and TOKEN_LINE.fullmatch(s) and line.startswith("   ")
        if is_token and (current or s.startswith("eyJ")):
            if not current:
                start = i
            current.append(s)
        elif allow_blank and current and not s:
            continue
        elif current:
            blocks.append((start, "".join(current)))
            current = []
    if current:
        blocks.append((start, "".join(current)))
    return blocks


def json_block_after(lines: list[str], index: int, wrapped: bool = False) -> dict:
    """First JSON object that starts after line `index`. With `wrapped`, long
    string values are folded across lines in the source and are re-joined."""
    start = next(i for i in range(index, len(lines)) if lines[i].strip() == "{" or lines[i].strip().startswith('{"'))
    depth, buf = 0, []
    for line in lines[start:]:
        buf.append(line)
        depth += line.count("{") - line.count("}")
        if depth == 0:
            break
    return json.loads("".join(l.strip() for l in buf) if wrapped else "\n".join(buf))


def public_only(jwk: dict) -> dict:
    return {k: v for k, v in jwk.items() if k not in ("d", "p", "q", "dp", "dq", "qi")}


def write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    print(f"wrote {path}")


def rfc9901(src: Path, out: Path) -> None:
    lines = rfc_text(src / "rfc9901.txt")
    key_at = next(i for i, l in enumerate(lines) if l.startswith("A.5.  Elliptic Curve Key"))
    write(out / "issuer-key.jwk.json", json.dumps(json_block_after(lines, key_at), indent=2) + "\n")

    names = {
        ("5.1", True): "5.1-issuance",
        ("5.2", False): "5.2-presentation-kb",
        ("A.1", True): "a1-simple-structured-presentation",
        ("A.2", True): "a2-complex-structured-presentation",
        ("A.3", True): "a3-sd-jwt-vc-issuance",
        ("A.3", False): "a3-sd-jwt-vc-presentation-kb",
        ("A.4", True): "a4-w3c-vcdm-issuance",
        ("A.4", False): "a4-w3c-vcdm-presentation-kb",
    }
    for start, token in token_blocks(lines):
        if "~" not in token:
            continue
        heading = next(lines[j] for j in range(start, 0, -1) if re.match(r"^(\d+\.\d+\.|A\.\d\.) ", lines[j]))
        number = heading.split()[0].rstrip(".")
        name = names[(number, token.endswith("~"))]
        write(out / f"{name}.sdjwt", token + "\n")
        # Presentations are followed by the Processed SD-JWT Payload.
        if name.endswith("-issuance"):
            continue
        for j in range(start, min(start + 120, len(lines))):
            if "Processed SD-" in lines[j] or "Processed" in lines[j] and "SD-JWT Payload" in lines[j + 1]:
                payload = json_block_after(lines, j)
                write(out / f"{name}.processed.json", json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
                break


def jws_example(lines: list[str], start_pat: str, end_pat: str, out: Path, name: str) -> None:
    body = section(lines, start_pat, end_pat)
    key_at = next(i for i, l in enumerate(body) if '{"kty"' in l)
    jwk = public_only(json_block_after(body, key_at, wrapped=True))
    # The complete compact serialization is the last token block; it is
    # printed with its '.' separators on their own lines.
    token = token_blocks(body, allow_blank=False)[-1][1]
    assert token.count(".") == 2, token
    json.loads(b64url(token.split(".")[0]))
    write(out / f"{name}.jws", token + "\n")
    write(out / f"{name}.jwk.json", json.dumps(jwk, indent=2) + "\n")


def w3c_eddsa(src: Path, out: Path) -> None:
    text = (src / "vc-di-eddsa.html").read_text()
    text = re.sub(r"<script.*?</script>|<style.*?</style>", "", text, flags=re.S)
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    # The appendix body (not its table-of-contents entry) starts with this sentence.
    at = re.search(r"B\.3 Representation: eddsa-jcs-2022\s+The signer needs", text).start()
    at = text.index(": Signed Credential", at)
    start = text.index("{", at)
    depth = 0
    for end in range(start, len(text)):
        depth += {"{": 1, "}": -1}.get(text[end], 0)
        if depth == 0:
            break
    credential = json.loads(text[start : end + 1])
    assert credential["proof"]["cryptosuite"] == "eddsa-jcs-2022"
    write(out / "b3-eddsa-jcs-2022.json", json.dumps(credential, indent=2) + "\n")


def main() -> None:
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    rfc9901(src, out / "rfc9901")
    lines7515 = rfc_text(src / "rfc7515.txt")
    jws_example(lines7515, r"^A\.2\.  Example JWS Using RSASSA", r"^A\.2\.2\.", out / "rfc7515", "a2-rs256")
    jws_example(lines7515, r"^A\.3\.  Example JWS Using ECDSA P-256", r"^A\.3\.2\.", out / "rfc7515", "a3-es256")
    lines8037 = rfc_text(src / "rfc8037.txt")
    jws_example(lines8037, r"^A\.1\.  Ed25519 Private Key", r"^A\.5\.", out / "rfc8037", "a4-ed25519")
    w3c_eddsa(src, out / "w3c-vc-di-eddsa")


if __name__ == "__main__":
    main()
