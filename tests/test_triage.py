"""Triage fields, decision sites, effort tier and score."""

from conftest import FIXTURES, by_file
from qready.model import DecisionSite
from qready.scanner import scan
from qready.triage import readiness_score, tier_for


def test_non_security_hashes(neg_scan):
    fs = by_file(neg_scan, "python/non_security_hash.py")
    assert len(fs) == 4  # still found (inventory) ...
    assert all(f.role == "non-security" for f in fs)  # ... but not security
    etag = [f for f in fs if f.function == "etag_for"][0]
    assert etag.usedforsecurity_false and "usedforsecurity=False" in etag.role_reason


def test_non_security_hashes_do_not_count(neg_scan):
    assert neg_scan.sites == [] and neg_scan.effort_tier == "S" and neg_scan.score == 100


def test_security_hash_is_security(pos_scan):
    f = [f for f in by_file(pos_scan, "python/crypto_uses.py") if f.function == "password_hash"][0]
    assert f.role == "security" and "passw" in f.role_reason


def test_owner_classification():
    r = scan(FIXTURES / "owners")
    owners = {f.file: f.owner for f in r.findings}
    assert owners == {
        "api/api.pb.go": "generated",
        "app/main.go": "first-party",
        "docs/example.py": "docs-example",
        "gen/models.go": "generated",
        "node_modules/jsonwebtoken/sign.js": "vendored",
        "tests/test_keys.py": "test",
        "vendor/github.com/acme/lib/keys.go": "vendored",
    }


def test_only_first_party_scores():
    r = scan(FIXTURES / "owners")
    assert [(s.file, s.points) for s in r.sites] == [("app/main.go", 2.0)]


def test_agility_persistence_and_sites():
    r = scan(FIXTURES / "triage")
    sites = {s.function: s for s in r.sites}
    # key size comes from config, but the algorithm (RSA) is fixed in code: hard-coded
    assert sites["fromConfig"].findings[0].agility == "hard-coded" and sites["fromConfig"].points == 2.0
    assert sites["persisted"].findings[0].persisted and sites["persisted"].points == 5.0
    assert sites["delegated"].findings[0].agility == "delegated" and sites["delegated"].points == 0.5
    # three calls in one function are one decision site
    assert len(sites["manyCalls"].findings) == 3 and sites["manyCalls"].points == 2.0
    assert r.effort_points == 9.5 and r.effort_tier == "M"


def test_return_type_is_not_a_tls_config_literal():
    r = scan(FIXTURES / "triage")
    assert [f.line for f in r.findings if f.rule_id == "go-tls-default"] == [20]


def test_tiers():
    assert [tier_for(x) for x in (0, 4.5, 5, 19.5, 20, 59, 60, 500)] == ["S", "S", "M", "M", "L", "L", "XL", "XL"]


def test_score_parts():
    score, parts = readiness_score([], [])
    assert score == 100 and parts["exposure_penalty"] == 0
    site = DecisionSite(file="a", function="f", algorithm="RSA", status="shor-broken", findings=[], points=3.0, reasons=[])
    score, parts = readiness_score([site], [])
    assert parts["exposure_penalty"] == 30.0 and score == 70  # 15*log2(1+3) = 30


def test_every_finding_has_reasons(pos_scan):
    for f in pos_scan.findings:
        assert f.owner_reason and f.role_reason and f.agility_reason and f.persisted_reason and f.nist, f.fid


def test_function_names(pos_scan):
    funcs = {(f.file, f.line): f.function for f in pos_scan.findings}
    assert funcs[("go/crypto_uses.go", 19)] == "keys"
    assert funcs[("csharp/CryptoUses.cs", 7)] == "Keys"
    assert funcs[("python/crypto_uses.py", 12)] == "make_rsa"
    assert funcs[("rust/crypto_uses.rs", 8)] == "digest"
