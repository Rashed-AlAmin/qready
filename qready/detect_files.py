"""Key material: PEM/DER certs and keys, SSH public keys, JWK files.

Keys are parsed with `cryptography` so the type and size are facts, not guesses.
Key material itself is never copied into the output: the snippet is a description.
"""

from __future__ import annotations

import base64
import json
import re

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519

from . import algorithms
from .model import Finding

PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)-----END \1-----", re.S)
SSH_PUB_RE = re.compile(r"(?<![\w-])(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+(AAAA[0-9A-Za-z+/=]+)")


def _unescape_pem(block: str) -> str:
    """A PEM pasted into JSON or a code string as one line: literal \\n escapes become newlines.

    Also drops string-concatenation seams such as `\\n" +\n  "` so a key split across source lines still parses.
    """
    if "\\n" not in block and '"' not in block:
        return block
    # `\n" +  "` (a source-code seam) or a bare `\n`. The + only counts between quotes: base64 lines can start with +.
    block = re.sub(r'\\n(?:["\']\s*\+\s*["\'])?', "\n", block)
    block = block.replace("\\r", "").replace("\\/", "/")
    return "\n".join(line.strip().strip('"\'') for line in block.split("\n"))


def _key_info(key) -> tuple[str, int | None]:
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return "RSA", key.key_size
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        return "ECDSA", key.curve.key_size
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey)):
        return "Ed25519", 256
    if isinstance(key, (ed448.Ed448PrivateKey, ed448.Ed448PublicKey)):
        return "Ed448", 456
    if isinstance(key, (x25519.X25519PrivateKey, x25519.X25519PublicKey)):
        return "X25519", 256
    if isinstance(key, (x448.X448PrivateKey, x448.X448PublicKey)):
        return "X448", 448
    if isinstance(key, (dsa.DSAPrivateKey, dsa.DSAPublicKey)):
        return "DSA", key.key_size
    if isinstance(key, (dh.DHPrivateKey, dh.DHPublicKey)):
        return "DH", key.key_size
    return "", None


HEADER_ALG = {"RSA": "RSA", "EC": "ECDSA", "DSA": "DSA", "OPENSSH": "", "ENCRYPTED": "", "": ""}


def _finding(rel, line, algorithm, size, what, kind="key"):
    primitive, status = algorithms.lookup(algorithm)
    weak = algorithm == "RSA" and size is not None and size < 2048 or (algorithm == "DSA")
    label = f"{what}: {algorithm}" + (f"-{size}" if size else "")
    f = Finding(rule_id=f"keyfile-{kind}", algorithm=algorithm, primitive=primitive, status=status,
                file=rel, line=line, language="key", snippet=label, source="key-file",
                key_size=size, weak_key=bool(weak), function="<key-file>")
    f.persisted = True
    f.persisted_reason = f"{what} is stored material; old copies must keep working until rotated"
    f.agility = "hard-coded"
    f.agility_reason = "key material committed as a file"
    return f


def scan_key_file(data: bytes, rel: str) -> list[Finding]:
    out: list[Finding] = []
    text = data.decode("utf-8", errors="replace")
    for m in PEM_RE.finditer(text):
        label = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        block = _unescape_pem(m.group(0)).encode()
        alg, size, what = "", None, label.title()
        try:
            if "CERTIFICATE" in label and "REQUEST" not in label:
                cert = x509.load_pem_x509_certificate(block)
                alg, size = _key_info(cert.public_key())
                what = "Certificate public key"
                sig = cert.signature_hash_algorithm
                if sig is not None and sig.name in ("sha1", "md5"):
                    out.append(_finding(rel, line, "SHA1-signature", None, f"Certificate signed with {sig.name.upper()}", "cert"))
            elif label == "OPENSSH PRIVATE KEY":
                alg, size = _key_info(serialization.load_ssh_private_key(block, password=None))
                what = "OpenSSH private key"
            elif "PRIVATE KEY" in label:
                alg, size = _key_info(serialization.load_pem_private_key(block, password=None))
                what = "Private key"
            elif "PUBLIC KEY" in label:
                alg, size = _key_info(serialization.load_pem_public_key(block))
                what = "Public key"
        except Exception:
            # Encrypted or unusual key: fall back to the PEM header ("BEGIN RSA PRIVATE KEY").
            alg = HEADER_ALG.get(label.split(" ")[0], "")
        if alg:
            kind = "cert" if "CERTIFICATE" in label else "key"
            out.append(_finding(rel, line, alg, size, what, kind))
    for m in SSH_PUB_RE.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        try:
            key = serialization.load_ssh_public_key(f"{m.group(1)} {m.group(2)}".encode())
            alg, size = _key_info(key)
        except Exception:
            alg = {"ssh-rsa": "RSA", "ssh-dss": "DSA", "ssh-ed25519": "Ed25519"}.get(m.group(1), "ECDSA")
            size = None
        if alg:
            out.append(_finding(rel, line, alg, size, "SSH public key", "ssh"))
    if not out and text.lstrip().startswith("{"):
        out += scan_jwk(text, rel)
    if not out and b"-----BEGIN" not in data and not text.lstrip().startswith("{"):
        out += _scan_der(data, rel)
    return out


def scan_embedded_pem(data: bytes, rel: str) -> list[Finding]:
    """PEM keys/certs pasted into source or config (e.g. a Go raw string). Same parsing as key files."""
    out = [f for f in scan_key_file(data, rel) if f.rule_id in ("keyfile-key", "keyfile-cert")]
    for f in out:
        f.rule_id = "embedded-pem"
        f.snippet += " (embedded in source)"
        f.agility_reason = "key material embedded in source"
    return out


def _scan_der(data: bytes, rel: str) -> list[Finding]:
    for loader, what in ((x509.load_der_x509_certificate, "Certificate public key"),
                         (lambda d: serialization.load_der_private_key(d, None), "Private key"),
                         (serialization.load_der_public_key, "Public key")):
        try:
            obj = loader(data)
        except Exception:
            continue
        key = obj.public_key() if hasattr(obj, "signature_hash_algorithm") else obj
        alg, size = _key_info(key)
        if alg:
            return [_finding(rel, 1, alg, size, what + " (DER)", "der")]
    return []


JWK_KTY = {"RSA": "RSA", "EC": "ECDSA", "OKP": "EdDSA"}


def scan_jwk(text: str, rel: str) -> list[Finding]:
    try:
        doc = json.loads(text)
    except ValueError:
        return []
    keys = doc.get("keys") if isinstance(doc, dict) and isinstance(doc.get("keys"), list) else [doc]
    out = []
    for k in keys:
        if not isinstance(k, dict) or k.get("kty") not in JWK_KTY:
            continue
        alg = JWK_KTY[k["kty"]]
        size = None
        if k["kty"] == "RSA" and isinstance(k.get("n"), str):
            try:
                n = k["n"] + "=" * (-len(k["n"]) % 4)
                size = int.from_bytes(base64.urlsafe_b64decode(n), "big").bit_length()
            except Exception:
                size = None
        if k["kty"] == "OKP" and k.get("crv") in ("X25519", "X448"):
            alg = k["crv"]
        elif k["kty"] == "OKP" and k.get("crv") in ("Ed25519", "Ed448"):
            alg = k["crv"]
        out.append(_finding(rel, 1, alg, size, "JWK " + ("private key" if "d" in k else "public key"), "jwk"))
    return out
