from pathlib import Path

import pytest

from qready.rules import load_rules
from qready.scanner import scan

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def rules():
    return load_rules()


@pytest.fixture(scope="session")
def pos_scan(rules):
    return scan(FIXTURES / "pos", rules=rules)


@pytest.fixture(scope="session")
def neg_scan(rules):
    return scan(FIXTURES / "neg", rules=rules)


def by_file(result, rel):
    return [f for f in result.findings if f.file == rel]
