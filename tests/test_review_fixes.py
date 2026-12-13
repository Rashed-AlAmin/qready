"""Regression tests for the independent review (FIX-FIRST round, 2026-12-14). One block per review item."""

import json
import textwrap

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from qready.outputs.markdown import to_markdown
from qready.outputs.tabular import to_json
from qready.scanner import scan


def _scan(tmp_path, files: dict):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text))
    return scan(tmp_path)


def _hits(r, rel=None):
    return [(f.file, f.line, f.algorithm) for f in r.findings if rel is None or f.file == rel]


# ---- item 1: algorithm names inside prose strings are not findings

def test_prose_strings_are_not_findings(tmp_path):
    r = _scan(tmp_path, {
        "a.py": '''
            log_msg = "we moved from ssh-rsa to ed25519 keys"
            msg = "Choose 'ES256' or \\"RS256\\""
            plan = "next year we adopt X25519MLKEM768 everywhere"
        ''',
        "b.js": 'const help = "Use RS256 or ES256 tokens; ed25519 is also fine";\n',
        "c.go": 'package c\nvar s = "please do not use ssh-rsa host keys"\n',
        "d.yaml": 'description: "we moved from ssh-rsa"\nnote: we moved from ssh-rsa to ed25519\n',
    })
    assert r.findings == [], _hits(r)


def test_algorithm_values_still_found(tmp_path):
    r = _scan(tmp_path, {
        "a.py": 'import jwt\ntok = jwt.encode({}, "k", algorithm="RS256")\nKEYS = [b"ssh-rsa", "ecdsa-sha2-nistp256"]\n',
        "b.js": "const opts = { algorithm: 'ES256' };\n",
        "c.yaml": 'alg: RS256\nhostkeys: "ssh-ed25519,rsa-sha2-512"\ngroups: [X25519, prime256v1]\n',
        "sshd_config": "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n",
    })
    got = set(_hits(r))
    assert ("a.py", 2, "RSA-signature") in got and ("a.py", 3, "RSA-signature") in got and ("a.py", 3, "ECDSA") in got
    assert ("b.js", 1, "ECDSA") in got
    assert ("c.yaml", 1, "RSA-signature") in got and ("c.yaml", 2, "Ed25519") in got and ("c.yaml", 3, "TLS-classical-kex") in got
    assert ("sshd_config", 1, "RSA-signature") in got


# ---- item 2: false negatives

def test_go_aliased_crypto_import(tmp_path):
    r = _scan(tmp_path, {"m.go": '''
        package m

        import (
        \tcrand "crypto/rand"
        \tcrsa "crypto/rsa"
        )

        func GenKey() { k, _ := crsa.GenerateKey(crand.Reader, 2048); _ = k }
        func notCrypto() { x := mycrsa.GenerateKey() ; _ = x }
    '''})
    assert _hits(r) == [("m.go", 9, "RSA")]


def test_java_algorithm_from_constant(tmp_path):
    r = _scan(tmp_path, {"C.java": '''
        class C {
            private static final String ALG = "RSA";
            private static final String HASH = "SHA-256";
            KeyPair a() throws Exception { return KeyPairGenerator.getInstance(ALG).generateKeyPair(); }
            void b() throws Exception { MessageDigest.getInstance(HASH); KeyPairGenerator.getInstance(OTHER); }
        }
    '''})
    assert _hits(r) == [("C.java", 5, "RSA")]


def test_node_create_sign_and_public_encrypt(tmp_path):
    r = _scan(tmp_path, {"s.js": '''
        const s = crypto.createSign('RSA-SHA256');
        const v = crypto.createVerify('RSA-SHA1');
        const e = crypto.publicEncrypt(pub, buf);
        const k = crypto.createSign('SHA256');
    '''})
    assert _hits(r) == [("s.js", 2, "RSA-signature"), ("s.js", 3, "SHA1-signature"), ("s.js", 4, "RSA")]


def test_pem_embedded_in_source(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption()).decode()
    truncated = "-----BEGIN RSA PRIVATE KEY-----\\nMIIBOgIBAAJBAKj3\\n-----END RSA PRIVATE KEY-----"
    r = _scan(tmp_path, {
        "keys.go": "package svc\n\nconst hardcodedKey = `" + pem + "`\n",
        "k.js": f'const k = "{truncated}";\n',
    })
    go = [f for f in r.findings if f.file == "keys.go"]
    assert [(f.line, f.algorithm, f.key_size, f.weak_key) for f in go] == [(3, "RSA", 1024, True)]
    js = [f for f in r.findings if f.file == "k.js"]
    assert [(f.algorithm, f.key_size) for f in js] == [("RSA", None)]  # unparsable: PEM header fallback
    assert pem.splitlines()[1] not in json.dumps(to_json(r))


# ---- item 3: triage

def test_config_parameter_does_not_make_algorithm_configurable(tmp_path):
    r = _scan(tmp_path, {"a.py": '''
        import settings
        from cryptography.hazmat.primitives.asymmetric import rsa
        def make():
            return rsa.generate_private_key(public_exponent=65537, key_size=settings.KEY_SIZE)
    '''})
    assert [f.agility for f in r.findings] == ["hard-coded"]


def test_saved_variable_is_not_persistence(tmp_path):
    r = _scan(tmp_path, {"a.py": '''
        from cryptography.hazmat.primitives.asymmetric import ec
        def save_cache_count(n):
            saved_count = n
            k = ec.generate_private_key(ec.SECP256R1())
            return k
    '''})
    assert [f.persisted for f in r.findings] == [False]


def test_save_call_is_persistence(tmp_path):
    r = _scan(tmp_path, {"a.py": '''
        from cryptography.hazmat.primitives.asymmetric import ec
        def make(store):
            k = ec.generate_private_key(ec.SECP256R1())
            store.save_key(k)
    '''})
    assert [f.persisted for f in r.findings] == [True]


# ---- item 4: Go >= 1.24 default TLS key exchange is hybrid PQ

TLS_GO = "package m\n\nimport \"crypto/tls\"\n\nfunc C() *tls.Config {\n\treturn &tls.Config{MinVersion: tls.VersionTLS13}\n}\n"


def _tls(tmp_path, gomod, extra=""):
    files = {"m.go": TLS_GO + extra}
    if gomod is not None:
        files["go.mod"] = gomod
    r = _scan(tmp_path, files)
    return [f for f in r.findings if f.rule_id == "go-tls-default"], r


def test_go124_default_tls_is_pq_ready_without_credit(tmp_path):
    fs, r = _tls(tmp_path, "module m\n\ngo 1.24\n")
    assert [(f.algorithm, f.status) for f in fs] == [("TLS-default-hybrid", "pq-ready")]
    assert "go.dev/doc/go1.24" in fs[0].nist
    assert r.score_parts["pq_credit"] == 0 and r.sites == []


def test_go_older_or_opted_out_stays_classical(tmp_path):
    for i, (gomod, extra) in enumerate([("module m\n\ngo 1.22\n", ""), ("module m\n\ngo 1.25\ngodebug tlsmlkem=0\n", ""),
                                        ("module m\n\ngo 1.24\n", "\nvar p = []tls.CurveID{}\nfunc d(c *tls.Config) { c.CurvePreferences = p }\n"),
                                        (None, "")]):
        fs, _ = _tls(tmp_path / str(i), gomod, extra)
        assert [f.status for f in fs] == ["shor-broken"], (gomod, extra)


# ---- item 5: 3DES compliance note

def test_3des_note_cites_sp800_131a(tmp_path):
    r = _scan(tmp_path, {"a.go": "package a\nfunc f(k []byte) { c, _ := des.NewTripleDESCipher(k); _ = c }\n"})
    assert "SP 800-131A" in r.findings[0].nist and "after 2023" in r.findings[0].nist
    md = to_markdown(r)
    assert "Disallowed in 2030" not in md and "SP 800-131A Rev. 2" in md


# ---- item 6: labels, dedupe, root path

def test_signature_labels(tmp_path):
    r = _scan(tmp_path, {
        "S.java": 'class S { void a() throws Exception { Signature.getInstance("SHA256withDSA"); }\n'
                  'void b() throws Exception { Signature.getInstance("MD5withRSA"); } }\n',
        "x.go": "package x\nvar a = x509.MD5WithRSA\nvar b = x509.SHA1WithRSA\n",
    })
    assert set(_hits(r)) == {("S.java", 1, "DSA"), ("S.java", 2, "MD5-signature"),
                             ("x.go", 2, "MD5-signature"), ("x.go", 3, "SHA1-signature")}


def test_ecdsa_with_curve_is_one_finding(tmp_path):
    r = _scan(tmp_path, {"e.go": "package e\nfunc f() { k, _ := ecdsa.GenerateKey(elliptic.P256(), nil); _ = k }\n"})
    assert _hits(r) == [("e.go", 2, "ECDSA")]


def test_findings_json_has_no_absolute_root(tmp_path):
    r = _scan(tmp_path, {"a.go": "package a\nvar x = md5.New()\n"})
    doc = to_json(r)
    assert doc["root"] == tmp_path.name and str(tmp_path) not in json.dumps(doc)
