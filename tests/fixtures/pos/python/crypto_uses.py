import hashlib
import ssl
from hashlib import md5 as legacy_md5

import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers import algorithms


def make_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def sign(key, msg):
    return key.sign(msg, padding.PKCS1v15(), hashes.SHA256())


def make_ec():
    return ec.generate_private_key(ec.SECP256R1())


def ecdsa_sign(key, msg):
    return key.sign(msg, ec.ECDSA(hashes.SHA256()))


def ecdh(key, peer):
    return key.exchange(ec.ECDH(), peer)


def make_ed():
    return ed25519.Ed25519PrivateKey.generate()


def make_x():
    return x25519.X25519PrivateKey.generate()


def make_dh():
    return dh.generate_parameters(generator=2, key_size=2048)


def make_dsa():
    return dsa.generate_private_key(key_size=2048)


def password_hash(password):
    return hashlib.md5(password).hexdigest()


def token_digest(token):
    return hashlib.sha1(token).digest()


def alias_password(password):
    return legacy_md5(password).hexdigest()


def new_style_password(password):
    return hashlib.new("md5", password)


def tdes(key):
    return algorithms.TripleDES(key)


def client_ctx():
    return ssl.create_default_context()


def pq_kem():
    return oqs.KeyEncapsulation("ML-KEM-768")


JWT_ALG = "RS256"
JWT_EC = "ES256"
SUITE = "ECDHE-RSA-AES128-GCM-SHA256"
LEGACY_SUITE = "DES-CBC3-SHA"
KEX = "curve25519-sha256"
HOSTKEY = "/etc/ssh/ssh_host_rsa_key"
