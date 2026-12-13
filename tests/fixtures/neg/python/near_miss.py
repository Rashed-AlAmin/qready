"""Docstring that mentions "RS256", "ES256", hashlib.md5 and rsa.generate_private_key."""
import hashlib
from ssl import SSLContext

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# rsa.generate_private_key(public_exponent=65537, key_size=2048)
# ecdsa only inside a comment: ec.ECDSA(hashes.SHA256())

universal = "universal parsable persist"
message = "We moved off RSA and ECDSA last year"


def digest(data):
    """Return hashlib.sha1-free digest ("RS256" in a docstring is not code)."""
    return hashlib.sha256(data).hexdigest()


def seal(key, nonce, data):
    return AESGCM(key).encrypt(nonce, data, None)


def md5(x):
    return x


md5("a local function named md5 is not hashlib.md5")


def fetch(url, ssl_context: SSLContext | None = None):
    return url
