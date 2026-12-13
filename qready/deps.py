"""Read dependency manifests and list crypto libraries (become CBOM library components)."""

from __future__ import annotations

import json
import re

from .model import Dependency

# Crypto-relevant libraries per ecosystem. Listed in the CBOM as library components.
KNOWN = {
    "pypi": {"cryptography", "pycryptodome", "pycryptodomex", "pyjwt", "python-jose",
             "paramiko", "pynacl", "rsa", "ecdsa", "pyopenssl", "jwcrypto",
             "liboqs-python", "oqs", "pqcrypto", "authlib", "itsdangerous", "passlib",
             "bcrypt", "josepy", "asyncssh", "fido2"},
    "go": {"golang.org/x/crypto", "github.com/cloudflare/circl", "github.com/golang-jwt/jwt",
           "github.com/go-jose/go-jose", "gopkg.in/square/go-jose.v2", "github.com/lestrrat-go/jwx",
           "filippo.io/age", "github.com/open-quantum-safe/liboqs-go", "filippo.io/mlkem768"},
    "npm": {"jsonwebtoken", "jose", "node-forge", "elliptic", "tweetnacl",
            "@noble/curves", "@noble/post-quantum", "crypto-js", "node-rsa", "jwks-rsa",
            "@peculiar/webcrypto", "openpgp", "bcrypt", "libsodium-wrappers"},
    "maven": {"org.bouncycastle", "io.jsonwebtoken", "com.nimbusds", "com.auth0",
              "org.apache.santuario", "org.conscrypt"},
    "cargo": {"rsa", "p256", "p384", "k256", "ring", "ed25519-dalek",
              "x25519-dalek", "rustls", "openssl", "ml-kem", "ml-dsa",
              "pqcrypto", "oqs", "aws-lc-rs", "jsonwebtoken", "md-5", "md5", "sha1"},
    "nuget": {"BouncyCastle.Cryptography", "Portable.BouncyCastle", "System.IdentityModel.Tokens.Jwt",
              "Microsoft.IdentityModel.Tokens", "NSec.Cryptography", "libsodium"},
}


def _norm(name: str) -> str:
    return name.lower().replace("_", "-")


def parse_manifest(name: str, text: str, rel: str) -> list[Dependency]:
    low = name.lower()
    found: list[tuple[str, str, str]] = []  # (ecosystem, name, version)
    if low == "go.mod":
        for m in re.finditer(r"^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+(v[\w.\-+]+)", text, re.M):
            found.append(("go", m.group(1), m.group(2)))
    elif low in ("requirements.txt",):
        for line in text.splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*([<>=!~].*)?$", line.split("#")[0])
            if m:
                found.append(("pypi", re.sub(r"\[.*\]", "", m.group(1)), (m.group(2) or "").strip()))
    elif low in ("pyproject.toml", "setup.cfg"):
        for m in re.finditer(r"""["']?([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*([<>=!~][^"',\n]*)?["']?\s*[,\n]""", text):
            found.append(("pypi", m.group(1), (m.group(3) or "").strip()))
    elif low == "package.json":
        try:
            doc = json.loads(text)
        except ValueError:
            doc = {}
        for sect in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            for k, val in (doc.get(sect) or {}).items():
                found.append(("npm", k, str(val)))
    elif low == "pom.xml":
        for m in re.finditer(r"<groupId>\s*([\w.\-]+)\s*</groupId>\s*<artifactId>\s*([\w.\-]+)\s*</artifactId>(?:\s*<version>\s*([^<]+)</version>)?", text):
            found.append(("maven", f"{m.group(1)}:{m.group(2)}", (m.group(3) or "").strip()))
    elif low == "cargo.toml":
        for m in re.finditer(r'^\s*([A-Za-z0-9_\-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*?version\s*=\s*"([^"]+)")', text, re.M):
            found.append(("cargo", m.group(1), m.group(2) or m.group(3) or ""))
    elif low.endswith(".csproj"):
        for m in re.finditer(r'<PackageReference\s+Include="([^"]+)"(?:\s+Version="([^"]+)")?', text):
            found.append(("nuget", m.group(1), m.group(2) or ""))

    out, seen = [], set()
    for eco, dep, ver in found:
        table = KNOWN[eco]
        hit = None
        for known in table:
            if eco == "maven" and dep.startswith(known):
                hit = known
            elif eco == "go" and (dep == known or dep.startswith(known + "/")):
                hit = known
            elif _norm(dep) == _norm(known):
                hit = known
        if hit and (eco, dep) not in seen:
            seen.add((eco, dep))
            out.append(Dependency(name=dep, ecosystem=eco, manifest=rel, version=ver))
    return out
