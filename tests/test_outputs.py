"""CBOM and SARIF validate against the official schemas; Markdown and CSV are complete."""

import csv
import io
import json
from pathlib import Path

import jsonschema
import pytest
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from qready.cli import main
from qready.outputs.cbom import to_cbom
from qready.outputs.markdown import to_markdown
from qready.outputs.sarif import to_sarif
from qready.outputs.tabular import CSV_FIELDS, csv_row

SCHEMAS = Path(__file__).parent / "schemas"


def _load(name):
    return json.loads((SCHEMAS / name).read_text())


@pytest.fixture(scope="module")
def cbom_validator():
    bom = _load("bom-1.6.schema.json")
    reg = Registry()
    for fn in ("spdx.schema.json", "jsf-0.82.schema.json"):
        doc = _load(fn)
        res = Resource.from_contents(doc, default_specification=DRAFT7)
        reg = reg.with_resource(fn, res).with_resource(doc.get("$id", fn), res)
        reg = reg.with_resource("http://cyclonedx.org/schema/" + fn, res)
    return jsonschema.Draft7Validator(bom, registry=reg)


def test_cbom_valid(pos_scan, cbom_validator):
    doc = to_cbom(pos_scan)
    errors = sorted(cbom_validator.iter_errors(doc), key=str)
    assert not errors, [e.message for e in errors[:5]]
    assert doc["specVersion"] == "1.6"
    assets = [c for c in doc["components"] if c["type"] == "cryptographic-asset"]
    rsa = [c for c in assets if c["name"] == "RSA"][0]
    assert rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert any(o["location"] == "python/crypto_uses.py" for o in rsa["evidence"]["occurrences"])


def test_cbom_schema_rejects_bad_doc(cbom_validator):
    """The validator itself works: a broken CBOM must fail."""
    assert list(cbom_validator.iter_errors({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                            "components": [{"type": "cryptographic-asset"}]}))


def test_sarif_valid(pos_scan, rules):
    schema = _load("sarif-schema-2.1.0.json")
    doc = to_sarif(pos_scan, rules)
    errors = list(jsonschema.Draft4Validator(schema).iter_errors(doc))
    assert not errors, [e.message for e in errors[:5]]
    assert len(doc["runs"][0]["results"]) == len(pos_scan.findings)
    assert list(jsonschema.Draft4Validator(schema).iter_errors({"version": "2.1.0", "runs": [{"results": []}]}))


def test_sarif_levels(pos_scan, rules):
    levels = {(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
               r["locations"][0]["physicalLocation"]["region"]["startLine"]): r["level"]
              for r in to_sarif(pos_scan, rules)["runs"][0]["results"]}
    assert levels[("python/crypto_uses.py", 48)] == "error"    # MD5 for a password
    assert levels[("python/crypto_uses.py", 12)] == "warning"  # RSA keygen
    assert levels[("python/crypto_uses.py", 72)] == "note"     # ML-KEM


def test_markdown_has_score_tier_and_deadlines(pos_scan):
    md = to_markdown(pos_scan)
    assert f"Readiness score: {pos_scan.score}/100" in md
    assert f"Effort tier: {pos_scan.effort_tier}" in md
    assert "Disallowed after 2035" in md and "NIST.IR.8547.pdf" in md


def test_csv_row(pos_scan):
    row = csv_row(pos_scan)
    assert set(row) == set(CSV_FIELDS)
    assert row["findings_total"] == len(pos_scan.findings)


def test_cli_writes_all_files(tmp_path, capsys):
    fixtures = Path(__file__).parent / "fixtures" / "pos"
    assert main(["scan", str(fixtures), "-o", str(tmp_path)]) == 0
    for name in ("report.md", "cbom.json", "sarif.json", "findings.json", "summary.csv"):
        assert (tmp_path / name).stat().st_size > 0
    rows = list(csv.DictReader(io.StringIO((tmp_path / "summary.csv").read_text())))
    assert len(rows) == 1


def test_cli_formats_to_stdout(capsys):
    fixtures = str(Path(__file__).parent / "fixtures" / "neg")
    for fmt in ("md", "json", "cbom", "sarif", "csv"):
        assert main(["scan", fixtures, "-f", fmt]) == 0
    assert "qready report" in capsys.readouterr().out


def test_cli_bad_path(capsys):
    assert main(["scan", "/nonexistent/qready"]) == 2
