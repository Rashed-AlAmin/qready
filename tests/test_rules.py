"""Detection: every rule has a known positive and a known negative, all green."""

import shutil
from pathlib import Path

import pytest
import yaml

from conftest import FIXTURES, by_file
from qready.rules import load_rules
from qready.scanner import scan

EXPECT = yaml.safe_load((FIXTURES / "expect.yaml").read_text())
COMMENT = {".py": "# ", ".yaml": "# ", ".conf": "# ", ".cfg": "# ", "": "# ", ".go": "// ", ".java": "// ", ".kt": "// ",
           ".c": "// ", ".js": "// ", ".ts": "// ", ".rs": "// ", ".cs": "// "}


def test_every_rule_has_a_positive_fixture(rules):
    covered = {rid for ids in EXPECT.values() for rid in ids}
    missing = sorted(r.id for r in rules if r.id not in covered)
    assert not missing, f"rules without a positive fixture: {missing}"


@pytest.mark.parametrize("rel", sorted(EXPECT))
def test_positive_fixture_fires_expected_rules(pos_scan, rel):
    fired = {f.rule_id for f in by_file(pos_scan, rel)}
    missing = sorted(set(EXPECT[rel]) - fired)
    assert not missing, f"{rel}: expected rules did not fire: {missing}"


@pytest.mark.parametrize("rel", sorted(EXPECT))
def test_commented_out_positive_is_negative(tmp_path, rules, rel):
    """Negative for every rule: the same text inside comments must not fire."""
    src = FIXTURES / "pos" / rel
    marker = COMMENT[src.suffix]
    dst = tmp_path / rel
    dst.parent.mkdir(parents=True)
    dst.write_text("\n".join(marker + line for line in src.read_text().splitlines()) + "\n")
    r = scan(tmp_path, rules=rules)
    assert r.findings == [], [(f.line, f.rule_id) for f in r.findings]


@pytest.mark.parametrize("rel", ["python/near_miss.py", "go/near_miss.go", "js/near_miss.js", "java/NearMiss.java",
                                 "c/near_miss.c", "rust/near_miss.rs", "csharp/NearMiss.cs", "config/app.yaml"])
def test_handwritten_near_miss_has_no_findings(neg_scan, rel):
    """Docstrings, word fragments ('universal', 'parsable'), AES-256-GCM and SHA-256 must not be flagged."""
    assert by_file(neg_scan, rel) == [], [(f.line, f.rule_id) for f in by_file(neg_scan, rel)]


def test_markdown_is_not_scanned(neg_scan):
    assert not [f for f in neg_scan.findings if f.file.endswith(".md")]


def test_python_alias_and_hashlib_new_are_resolved(pos_scan):
    lines = {f.line for f in by_file(pos_scan, "python/crypto_uses.py") if f.rule_id == "py-hash-md5"}
    assert lines == {48, 56, 60}  # hashlib.md5, `md5 as legacy_md5`, hashlib.new("md5")


def test_js_url_string_does_not_start_a_comment(pos_scan):
    js = by_file(pos_scan, "js/crypto_uses.js")
    assert any(f.algorithm == "SHA-1" and "http://" in f.snippet for f in js)


def test_dedupe_one_finding_per_line_and_algorithm(pos_scan):
    keys = [(f.file, f.line, f.algorithm) for f in pos_scan.findings]
    assert len(keys) == len(set(keys))


def test_removing_a_rule_breaks_its_fixture(tmp_path):
    """Mutation guard: the positive test must notice a deleted rule."""
    for name in ("go.yaml",):
        shutil.copy(Path(__file__).parent.parent / "qready" / "rules" / name, tmp_path / name)
    full = load_rules(tmp_path)
    cut = load_rules(tmp_path, exclude={"go-ecdsa"})
    r_full = scan(FIXTURES / "pos" / "go", rules=full)
    r_cut = scan(FIXTURES / "pos" / "go", rules=cut)
    assert any(f.rule_id == "go-ecdsa" for f in r_full.findings)
    assert not any(f.rule_id == "go-ecdsa" for f in r_cut.findings)


def test_rule_typo_in_algorithm_fails_fast(tmp_path):
    (tmp_path / "bad.yaml").write_text("- id: x\n  languages: [go]\n  pattern: 'foo'\n  algorithm: RSAA\n")
    with pytest.raises(KeyError):
        load_rules(tmp_path)
