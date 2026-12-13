"""Real-repo checks. They run only when the demo clones exist under work/ (gitignored)."""

from pathlib import Path

import pytest

from qready.scanner import scan

WORK = Path(__file__).parent.parent / "work"


@pytest.mark.skipif(not (WORK / "pyjwt").is_dir(), reason="work/pyjwt not cloned")
def test_pyjwt_known_positive():
    r = scan(WORK / "pyjwt")
    algs = {f.algorithm for f in r.findings if f.owner == "first-party"}
    assert {"RSA", "EC"} & algs and ("RSA-signature" in algs or "RSA" in algs)


@pytest.mark.skipif(not (WORK / "markupsafe").is_dir(), reason="work/markupsafe not cloned")
def test_markupsafe_known_negative():
    r = scan(WORK / "markupsafe")
    assert [f for f in r.findings if f.owner == "first-party"] == []
