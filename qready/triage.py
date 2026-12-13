"""Triage: owner, role, agility, persistence per finding (DESIGN.md 5.2), then effort and score (5.3, 5.4).

Every field gets a written reason, so a reader can argue with each call.
All weights and thresholds below are the pre-pilot first guess (DESIGN.md 5.3); see README "Effort model".
"""

from __future__ import annotations

import math
import re
from collections import defaultdict

from . import algorithms
from .model import LEGACY_WEAK, PQ_READY, SHOR_BROKEN, DecisionSite, Finding

WINDOW = 3  # +/- lines for keyword checks

NON_SECURITY_RE = re.compile(
    r"(checksum|e_?tag|cache|fingerprint|dedup|\bgit\b|object.?id|\boid\b|content.?md5|md5sum|sha1sum|file.?hash|"
    r"hash.?file|uuid|shard|bucket|partition|consistent.?hash|gravatar|avatar|colou?r|not (used )?for security|"
    r"non.?security|nosec|integrity check of (the )?download|cache.?key|lookup|identifier|digest of the file)", re.I)
SECURITY_RE = re.compile(
    r"(passw|\bpwd\b|\bsign|signature|verif|hmac|token|jwt|\bcert|\bauth(?!or)|secret|credential|nonce|\bsalt|session|csrf|"
    r"private|\bkdf\b|pbkdf|crypt|\bmac\b|login|apikey|api_key)", re.I)
PERSIST_RE = re.compile(
    r"(\bpem\b|pkcs ?#?(1|8|12)|marshal|serializ|public_bytes|private_bytes|to_pem|from_pem|load_pem|load_der|jwk|jwks|"
    r"\bkid\b|known_hosts|authorized_keys|host.?key|x509|certificate|\bcsr\b|keystore|truststore|\.store\(|database|migration|"
    r"write.?file|(?<![\w.])save\s*\(|\.save\w*\s*\(|(?<![\w.])persist\s*\(|\.persist\w*\s*\(|export_key|exportkey|import_key|importkey)", re.I)
LONG_LIVED_RE = re.compile(r"(cert|x509|release|jwt|token|\bcsr\b|issu|ca\b|root|attest|sbom|provenance)", re.I)
ROLE_PRIMITIVES = {"hash", "block-cipher", "stream-cipher"}


def _window(lines: list[str], line: int, size: int = WINDOW) -> str:
    a, b = max(0, line - 1 - size), min(len(lines), line + size)
    return "\n".join(lines[a:b])


def _numbered_window(lines: list[str], line: int, size: int = WINDOW) -> str:
    a, b = max(0, line - 1 - size), min(len(lines), line + size)
    return "\n".join(f"{'>' if i + 1 == line else ' '}{i + 1:5d}| {lines[i][:160]}" for i in range(a, b))


def triage_finding(f: Finding, lines: list[str], owner: str, owner_reason: str) -> Finding:
    f.owner, f.owner_reason = owner, owner_reason
    f.nist = algorithms.nist_note(f.algorithm, f.status, f.weak_key)
    here = lines[f.line - 1] if 0 < f.line <= len(lines) else f.snippet
    win = _window(lines, f.line) if lines else f.snippet
    f.context = _numbered_window(lines, f.line) if lines else f.snippet

    # Role
    if f.status == PQ_READY:
        f.role, f.role_reason = "security", "post-quantum algorithm (credit, not a problem)"
    elif f.usedforsecurity_false:
        f.role, f.role_reason = "non-security", "call passes usedforsecurity=False"
    elif f.primitive not in ROLE_PRIMITIVES:
        f.role, f.role_reason = "security", f"{f.primitive} primitive is security-relevant by nature"
    else:
        f.role, f.role_reason = _hash_role(here, win)

    # Agility
    hint = f.rule_hints.get("agility")
    if f.source == "key-file":
        pass  # set by the key-file detector
    elif hint == "delegated":
        f.agility, f.agility_reason = "delegated", "algorithm comes from the library/runtime default; fix = upgrade or configure it."
        if f.language == "python":
            f.agility_reason += " The key exchange depends on the OpenSSL build Python links against; the source does not say which."
    elif f.source == "config":
        f.agility, f.agility_reason = "configurable", "algorithm is set in a config file"
    else:
        # Every code rule matches a literal algorithm name or an algorithm-specific API, so the algorithm
        # choice itself is fixed in code. A config-driven parameter (key size, curve object) does not change that.
        f.agility, f.agility_reason = "hard-coded", "algorithm is named literally at the call site (parameters may still come from config)"

    # Persistence / interop
    if f.source != "key-file":
        m = PERSIST_RE.search(win)
        if f.rule_hints.get("interop"):
            f.persisted, f.persisted_reason = True, "algorithm identifier is shared with other parties (token, protocol, certificate or config)"
        elif m and f.status != PQ_READY:
            f.persisted, f.persisted_reason = True, f"nearby code touches stored or exchanged material: '{m.group(0)}'"
        else:
            f.persisted, f.persisted_reason = False, "no sign of stored keys or wire identifiers within 3 lines"

    lm = LONG_LIVED_RE.search(win)
    f.long_lived_signature = f.primitive == "signature" and f.status != PQ_READY and lm is not None
    return f


def _hash_role(here: str, win: str) -> tuple[str, str]:
    for text, where in ((here, "on the line"), (win, "within 3 lines")):
        ns, sec = NON_SECURITY_RE.search(text), SECURITY_RE.search(text)
        if ns and not sec:
            return "non-security", f"non-security keyword {where}: '{ns.group(0)}'"
        if sec and not ns:
            return "security", f"security keyword {where}: '{sec.group(0)}'"
        if sec and ns:
            return "unclear", f"both security ('{sec.group(0)}') and non-security ('{ns.group(0)}') keywords {where}"
    return "unclear", "no role keyword within 3 lines"


# ---------------------------------------------------------------- effort (DESIGN.md 5.3)

TIERS = ((5, "S"), (20, "M"), (60, "L"))  # S < 5, M 5-19, L 20-59, XL >= 60


def counts_toward_effort(f: Finding) -> bool:
    """First-party work that has to migrate: Shor-broken, or legacy-weak used for security."""
    if f.owner != "first-party":
        return False
    if f.status == SHOR_BROKEN:
        return True
    return f.status == LEGACY_WEAK and f.role == "security"


def site_points(findings: list[Finding]) -> tuple[float, list[str]]:
    agility = "hard-coded" if any(f.agility == "hard-coded" for f in findings) else \
        "configurable" if any(f.agility == "configurable" for f in findings) else "delegated"
    if agility == "delegated":
        return 0.5, ["delegated to a library default: 0.5 total"]
    pts, why = 1.0, ["base 1"]
    if agility == "hard-coded":
        pts += 1
        why.append("hard-coded +1")
    else:
        why.append("configurable +0")
    if any(f.persisted for f in findings):
        pts += 3
        why.append("persisted/interop +3")
    if any(f.long_lived_signature for f in findings):
        pts += 1
        why.append("signature on long-lived artefact +1")
    return pts, why


def group_sites(findings: list[Finding]) -> list[DecisionSite]:
    groups = defaultdict(list)
    for f in findings:
        if counts_toward_effort(f):
            groups[(f.file, f.function, f.algorithm)].append(f)
    sites = []
    for (file, func, alg), fs in groups.items():
        pts, why = site_points(fs)
        sites.append(DecisionSite(file=file, function=func, algorithm=alg, status=fs[0].status,
                                  findings=fs, points=pts, reasons=why))
    sites.sort(key=lambda s: (-s.points, s.file, s.function, s.algorithm))
    return sites


def tier_for(points: float) -> str:
    for limit, name in TIERS:
        if points < limit:
            return name
    return "XL"


# ---------------------------------------------------------------- score (DESIGN.md 5.4)

def readiness_score(sites: list[DecisionSite], findings: list[Finding]) -> tuple[int, dict]:
    shor_points = sum(s.points for s in sites if s.status == SHOR_BROKEN)
    exposure = min(60.0, 15.0 * math.log2(1 + shor_points))
    legacy_sites = [s for s in sites if s.status == LEGACY_WEAK]
    weak_keys = {(f.file, f.line) for f in findings if f.owner == "first-party" and f.weak_key and f.status == SHOR_BROKEN}
    legacy = min(25.0, 5.0 * (len(legacy_sites) + len(weak_keys)))
    # Credit only for explicit PQ choices; a runtime default that happens to be hybrid earns none.
    pq_sites = {(f.file, f.function, f.algorithm) for f in findings
                if f.status == PQ_READY and f.owner == "first-party" and f.algorithm != "TLS-default-hybrid"}
    pq_credit = min(15.0, 5.0 * len(pq_sites))
    raw = 100 - exposure - legacy + pq_credit
    score = int(round(max(0.0, min(100.0, raw))))
    return score, {
        "shor_points": round(shor_points, 1),
        "exposure_penalty": round(exposure, 1),
        "legacy_sites": len(legacy_sites) + len(weak_keys),
        "legacy_penalty": round(legacy, 1),
        "pq_sites": len(pq_sites),
        "pq_credit": round(pq_credit, 1),
        "formula": "score = clamp(100 - min(60, 15*log2(1+shor_points)) - min(25, 5*legacy_sites) + min(15, 5*pq_sites), 0, 100)",
    }
