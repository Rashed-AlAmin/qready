"""Canonical algorithm table and NIST IR 8547 dates.

Each rule names an algorithm; its primitive and quantum status default from this table.
Dates come from NIST IR 8547 (final, October 2026), Tables 2 and 4 and footnote 4:
https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
TDEA (3DES) is not in IR 8547; its dates come from NIST SP 800-131A Rev. 2 (March 2019), Table 1:
https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf
"""

from .model import LEGACY_WEAK, PQ_READY, SHOR_BROKEN

ALGORITHMS = {
    # Shor-broken public-key algorithms
    "RSA": ("pke", SHOR_BROKEN),
    "RSA-signature": ("signature", SHOR_BROKEN),
    "ECDSA": ("signature", SHOR_BROKEN),
    "EC": ("other", SHOR_BROKEN),          # elliptic-curve key or curve, use not visible at the site
    "ECDH": ("key-agree", SHOR_BROKEN),
    "EdDSA": ("signature", SHOR_BROKEN),
    "Ed25519": ("signature", SHOR_BROKEN),
    "Ed448": ("signature", SHOR_BROKEN),
    "X25519": ("key-agree", SHOR_BROKEN),
    "X448": ("key-agree", SHOR_BROKEN),
    "DH": ("key-agree", SHOR_BROKEN),
    "TLS-classical-kex": ("key-agree", SHOR_BROKEN),
    "TLS-library-default": ("other", SHOR_BROKEN),
    # Weak today
    "DSA": ("signature", LEGACY_WEAK),
    "MD5": ("hash", LEGACY_WEAK),
    "MD4": ("hash", LEGACY_WEAK),
    "SHA-1": ("hash", LEGACY_WEAK),
    "SHA1-signature": ("signature", LEGACY_WEAK),
    "MD5-signature": ("signature", LEGACY_WEAK),
    "3DES": ("block-cipher", LEGACY_WEAK),
    "DES": ("block-cipher", LEGACY_WEAK),
    "RC4": ("stream-cipher", LEGACY_WEAK),
    "Blowfish": ("block-cipher", LEGACY_WEAK),
    # Post-quantum / hybrid
    "ML-KEM": ("kem", PQ_READY),
    "ML-DSA": ("signature", PQ_READY),
    "SLH-DSA": ("signature", PQ_READY),
    "X25519MLKEM768": ("kem", PQ_READY),
    "sntrup761x25519": ("kem", PQ_READY),
    "PQ-other": ("other", PQ_READY),
    # Go >= 1.24 tls.Config with nil CurvePreferences: hybrid X25519MLKEM768 is in the default set
    "TLS-default-hybrid": ("kem", PQ_READY),
}

NIST_SHOR = "NIST IR 8547: deprecated after 2030, disallowed after 2035"
NIST_NOTES = {
    "DSA": "Not in NIST IR 8547 Tables 2/4; DSA is no longer approved for new signatures (FIPS 186-5)",
    "MD5": "Not a NIST-approved hash; broken for collision resistance today",
    "MD4": "Not a NIST-approved hash; broken today",
    "SHA-1": "NIST IR 8547 fn. 4: SHA-1 deprecated; disallowed in FIPS-validated modules after 2030",
    "SHA1-signature": "SHA-1 signatures: deprecated now; disallowed in FIPS-validated modules after 2030 (IR 8547 fn. 4)",
    "MD5-signature": "MD5/MD2 signatures: not NIST-approved; collisions are practical today",
    "3DES": "NIST SP 800-131A Rev. 2 (2019), Table 1: three-key TDEA encryption disallowed after 2023 (decryption: legacy use only); two-key TDEA encryption already disallowed",
    "DES": "Not approved; 56-bit key is breakable today",
    "RC4": "Not a NIST-approved cipher; broken today",
    "Blowfish": "Not a NIST-approved cipher; 64-bit block",
}
NIST_PQ = "NIST PQC standard or hybrid (FIPS 203/204/205): the migration target"
GO_TLS_NOTE = ("Go 1.24+ enables X25519MLKEM768 by default when Config.CurvePreferences is nil "
               "(https://go.dev/doc/go1.24, crypto/tls); GODEBUG tlsmlkem=0 turns it off. "
               "Certificate signatures are still classical and are reported separately.")


def lookup(name: str):
    """Return (primitive, status) for a canonical algorithm name."""
    if name not in ALGORITHMS:
        raise KeyError(f"unknown algorithm {name!r}: add it to qready/algorithms.py")
    return ALGORITHMS[name]


def nist_note(algorithm: str, status: str, weak_key: bool = False) -> str:
    if algorithm == "TLS-default-hybrid":
        return GO_TLS_NOTE
    if status == PQ_READY:
        return NIST_PQ
    if algorithm in NIST_NOTES:
        return NIST_NOTES[algorithm]
    note = NIST_SHOR
    if weak_key:
        note += "; key below 112-bit strength is already disallowed"
    return note
