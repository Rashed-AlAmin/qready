"""Data types shared by every part of qready."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


# Quantum status values (DESIGN.md section 3).
SHOR_BROKEN = "shor-broken"    # RSA / ECC / DH: broken by Shor's algorithm on a large quantum computer
LEGACY_WEAK = "legacy-weak"    # MD5, SHA-1, DES/3DES, RC4, DSA, RSA < 2048: weak already today
PQ_READY = "pq-ready"          # ML-KEM, ML-DSA, SLH-DSA, hybrids such as X25519MLKEM768

STATUSES = (SHOR_BROKEN, LEGACY_WEAK, PQ_READY)


@dataclass
class Finding:
    rule_id: str
    algorithm: str
    primitive: str          # CycloneDX primitive name (signature, pke, key-agree, kem, hash, ...)
    status: str             # one of STATUSES
    file: str               # path relative to the scan root, forward slashes
    line: int               # 1-based
    language: str
    snippet: str            # the source line, trimmed (never key material)
    source: str = "code"    # code | python-ast | config | key-file
    key_size: int | None = None
    weak_key: bool = False  # e.g. RSA below 2048 bits
    function: str = "<module>"
    usedforsecurity_false: bool = False
    # Triage (DESIGN.md section 5.2). Each value comes with a written reason.
    owner: str = "first-party"
    owner_reason: str = ""
    role: str = "security"
    role_reason: str = ""
    agility: str = "hard-coded"
    agility_reason: str = ""
    persisted: bool = False
    persisted_reason: str = ""
    long_lived_signature: bool = False
    nist: str = ""
    context: str = ""        # +/- 3 lines around the finding (for hand labelling)
    rule_hints: dict = field(default_factory=dict, repr=False)

    @property
    def fid(self) -> str:
        return f"{self.file}:{self.line}:{self.rule_id}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("rule_hints", None)
        d["id"] = self.fid
        return d


@dataclass
class Dependency:
    name: str
    ecosystem: str
    manifest: str
    version: str = ""


@dataclass
class DecisionSite:
    file: str
    function: str
    algorithm: str
    status: str
    findings: list
    points: float
    reasons: list


@dataclass
class ScanResult:
    root: str
    tool_version: str
    scan_date: str
    files_scanned: int
    findings: list
    dependencies: list
    sites: list
    effort_points: float
    effort_tier: str
    score: int
    score_parts: dict
    commit: str = ""
    repo: str = ""
    skipped: dict = field(default_factory=dict)
