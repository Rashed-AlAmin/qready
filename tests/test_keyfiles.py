"""PEM/DER certs and keys, SSH keys, JWK: real types and sizes. Keys are generated here, never committed."""

import base64
import datetime as dt
import json

import shutil
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from qready.outputs.tabular import to_json
from qready.scanner import scan


def _pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _cert(key, hash_alg):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "qready-test")])
    now = dt.datetime(2026, 1, 1)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=1)).sign(key, hash_alg))


@pytest.fixture(scope="module")
def keydir(tmp_path_factory):
    d = tmp_path_factory.mktemp("keys")
    r1024 = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    r4096 = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    eck = ec.generate_private_key(ec.SECP256R1())
    edk = ed25519.Ed25519PrivateKey.generate()
    (d / "rsa1024.pem").write_bytes(_pem(r1024))
    (d / "rsa4096.key").write_bytes(_pem(r4096))
    # cryptography >= 45 refuses to sign with SHA-1, so the legacy cert comes from the openssl CLI.
    (d / "ec.tmp").write_bytes(_pem(eck))
    if shutil.which("openssl"):
        subprocess.run(["openssl", "req", "-x509", "-new", "-key", str(d / "ec.tmp"), "-sha1", "-subj", "/CN=t",
                        "-days", "1", "-out", str(d / "ec_sha1.crt")], check=True, capture_output=True)
    else:
        (d / "ec_sha1.crt").write_bytes(_cert(eck, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    (d / "ec.tmp").unlink()
    (d / "rsa.der").write_bytes(_cert(r1024, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
    (d / "id_ecdsa").write_bytes(eck.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                   serialization.NoEncryption()))
    ssh = edk.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    (d / "id_ed25519.pub").write_bytes(ssh + b" test@example\n")
    (d / "known_hosts").write_bytes(b"example.com " + r4096.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH) + b"\n")
    n = r4096.public_key().public_numbers().n
    jwk = {"keys": [{"kty": "RSA", "n": base64.urlsafe_b64encode(n.to_bytes(512, "big")).decode().rstrip("="), "e": "AQAB"},
                    {"kty": "OKP", "crv": "Ed25519", "x": "abc"}]}
    (d / "jwks.json").write_text(json.dumps(jwk))
    return d, _pem(r1024)


@pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl CLI for the SHA-1 cert")
def test_key_types_and_sizes(keydir):
    d, _ = keydir
    r = scan(d)
    got = sorted((f.file, f.algorithm, f.key_size) for f in r.findings)
    assert got == sorted([
        ("ec_sha1.crt", "ECDSA", 256), ("ec_sha1.crt", "SHA1-signature", None),
        ("id_ecdsa", "ECDSA", 256), ("id_ed25519.pub", "Ed25519", 256), ("jwks.json", "Ed25519", None), ("jwks.json", "RSA", 4096),
        ("known_hosts", "RSA", 4096), ("rsa.der", "RSA", 1024), ("rsa1024.pem", "RSA", 1024),
        ("rsa4096.key", "RSA", 4096),
    ])


def test_weak_rsa_flagged(keydir):
    d, _ = keydir
    r = scan(d)
    weak = {f.file for f in r.findings if f.weak_key}
    assert weak == {"rsa1024.pem", "rsa.der"}
    assert all(f.persisted for f in r.findings)


def test_key_material_never_in_output(keydir):
    d, pem = keydir
    body = b"".join(pem.splitlines()[1:3]).decode()
    dumped = json.dumps(to_json(scan(d)))
    assert body[:40] not in dumped
