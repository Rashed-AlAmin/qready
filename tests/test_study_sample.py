"""Batch study runner, labelling sheet sampler and precision maths."""

import csv
import json
import subprocess
from pathlib import Path

import pytest

from qready.cli import main
from qready.precision import compute, format_report, wilson
from qready.sample import SHEET_FIELDS
from qready.study import parse_repos, run_study

POS = Path(__file__).parent / "fixtures" / "pos"


def _git(*args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def local_repo(tmp_path):
    repo = tmp_path / "srcrepo"
    repo.mkdir()
    (repo / "main.go").write_text("package main\nfunc main() { k, _ := rsa.GenerateKey(rand.Reader, 2048); _ = k }\n")
    _git("init", "-q", cwd=repo)
    _git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "add", ".", cwd=repo)
    _git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "x", cwd=repo)
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()
    return repo, sha


def test_parse_repos():
    got = parse_repos("# comment\nkeycloak/keycloak abc123\n\nfile:///x/y.git\n")
    assert got == [("keycloak/keycloak", "https://github.com/keycloak/keycloak.git", "abc123"), ("y", "file:///x/y.git", "")]


def test_study_pins_sha_deletes_clone_and_resumes(tmp_path, local_repo):
    repo, sha = local_repo
    lst = tmp_path / "repos.txt"
    lst.write_text(f"file://{repo} {sha}\nfile://{tmp_path}/missing.git\n")
    out, work = tmp_path / "out", tmp_path / "work"
    run_study(str(lst), str(out), str(work), log=lambda *_: None)
    rows = list(csv.DictReader(open(out / "study.csv")))
    assert len(rows) == 1 and rows[0]["commit"] == sha and rows[0]["first_party_shor_broken"] == "1"
    assert (out / "srcrepo" / "cbom.json").exists()
    assert list(work.iterdir()) == []  # clone deleted
    assert "missing" in (out / "failures.csv").read_text()  # bad repo logged, batch continued
    logs = []
    run_study(str(lst), str(out), str(work), log=logs.append)
    assert any(l.startswith("skip srcrepo") for l in logs)
    assert len(list(csv.DictReader(open(out / "study.csv")))) == 1


def test_wilson_known_value():
    lo, hi = wilson(8, 10)
    assert round(lo, 3) == 0.490 and round(hi, 3) == 0.943


def _sample(tmp_path, n):
    assert main(["scan", str(POS), "-o", str(tmp_path / "scan")]) == 0
    sheet = tmp_path / "sheet.csv"
    keys = tmp_path / "keys"
    assert main(["sample", str(tmp_path / "scan" / "findings.json"), "-n", str(n), "--seed", "1", "-o", str(sheet),
                 "--key-dir", str(keys)]) == 0
    assert not (tmp_path / "sheet.key.csv").exists()  # never next to the sheet
    return sheet, keys / "sheet.key.csv"


def test_sample_sheet_is_blind_and_stratified(tmp_path):
    sheet, key = _sample(tmp_path, 20)
    rows = list(csv.DictReader(open(sheet)))
    assert len(rows) == 20 and list(rows[0]) == SHEET_FIELDS
    assert "role" not in rows[0] and "owner" not in rows[0]  # tool verdicts hidden
    assert len({r["language"] for r in rows}) >= 5            # several strata represented
    keyrows = list(csv.DictReader(open(key)))
    assert [k["sample_id"] for k in keyrows] == [r["sample_id"] for r in rows]


def test_sample_is_reproducible(tmp_path):
    a, _ = _sample(tmp_path / "a", 15)
    b, _ = _sample(tmp_path / "b", 15)
    strip = lambda p: [(r["file"], r["line"]) for r in csv.DictReader(open(p))]
    assert strip(a) == strip(b)


def test_precision_no_labels_gives_no_number(tmp_path):
    sheet, key = _sample(tmp_path, 10)
    out = format_report(compute(str(sheet), str(key)))
    assert "no precision number" in out


def test_precision_from_labels(tmp_path):
    sheet, key = _sample(tmp_path, 10)
    rows = list(csv.DictReader(open(sheet)))
    for i, r in enumerate(rows):
        r["algorithm_correct"] = "Y" if i < 8 else "N"
        r["role_label"] = "security"
    with open(sheet, "w", newline="") as fh:
        w = csv.DictWriter(fh, SHEET_FIELDS)
        w.writeheader()
        w.writerows(rows)
    res = compute(str(sheet), str(key))
    assert res["labelled"] == 10 and res["algorithm"]["overall"]["correct"] == 8
    assert round(res["algorithm"]["overall"]["ci95"][0], 3) == 0.490
    assert "fewer than 30" in format_report(res)


def test_key_next_to_sheet_is_refused(tmp_path):
    from qready.sample import write_sheet
    with pytest.raises(ValueError):
        write_sheet([], str(tmp_path / "s.csv"), key_dir=tmp_path)


def test_precision_cli_finds_key_in_key_dir(tmp_path, capsys):
    sheet, key = _sample(tmp_path, 5)
    assert main(["precision", str(sheet), "--key-dir", str(key.parent)]) == 0
    assert "Rows in sheet: 5" in capsys.readouterr().out


def test_role_unclear_is_not_disagreement(tmp_path):
    sheet, key = _sample(tmp_path, 10)
    rows = list(csv.DictReader(open(sheet)))
    for i, r in enumerate(rows):
        r["algorithm_correct"] = "Y"
        r["role_label"] = "security" if i < 3 else "unclear"
    with open(sheet, "w", newline="") as fh:
        w = csv.DictWriter(fh, SHEET_FIELDS)
        w.writeheader()
        w.writerows(rows)
    res = compute(str(sheet), str(key))
    tool_sec_rows = sum(1 for k in csv.DictReader(open(key)) if k["role"] == "security")
    assert res["role"]["unclear"] == 7 and res["role"]["decided"] == 3
    assert res["role"]["agreement"] == sum(1 for k in list(csv.DictReader(open(key)))[:3] if k["role"] == "security") / 3
    assert "most role labels are 'unclear'" in format_report(res)
    assert tool_sec_rows >= res["role"]["security_calls"]
