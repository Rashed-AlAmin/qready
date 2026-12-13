"""CSV row per repo (for the study) and a JSON dump of all findings."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from ..model import STATUSES, ScanResult

CSV_FIELDS = ["repo", "commit", "scan_date", "tool_version", "files_scanned", "findings_total"] + \
    [f"status_{s}" for s in STATUSES] + \
    [f"owner_{o}" for o in ("first-party", "test", "docs-example", "vendored", "generated")] + \
    [f"role_{r}" for r in ("security", "non-security", "unclear")] + \
    ["first_party_shor_broken", "decision_sites", "effort_points", "effort_tier", "score",
     "exposure_penalty", "legacy_penalty", "pq_credit"]


def csv_row(r: ScanResult) -> dict:
    st = Counter(f.status for f in r.findings)
    ow = Counter(f.owner for f in r.findings)
    ro = Counter(f.role for f in r.findings)
    row = {"repo": r.repo, "commit": r.commit, "scan_date": r.scan_date, "tool_version": r.tool_version,
           "files_scanned": r.files_scanned, "findings_total": len(r.findings)}
    row.update({f"status_{s}": st.get(s, 0) for s in STATUSES})
    row.update({f"owner_{o}": ow.get(o, 0) for o in ("first-party", "test", "docs-example", "vendored", "generated")})
    row.update({f"role_{x}": ro.get(x, 0) for x in ("security", "non-security", "unclear")})
    row.update({
        "first_party_shor_broken": sum(1 for f in r.findings if f.owner == "first-party" and f.status == "shor-broken"),
        "decision_sites": len(r.sites), "effort_points": r.effort_points, "effort_tier": r.effort_tier, "score": r.score,
        "exposure_penalty": r.score_parts["exposure_penalty"], "legacy_penalty": r.score_parts["legacy_penalty"],
        "pq_credit": r.score_parts["pq_credit"],
    })
    return row


def to_json(r: ScanResult) -> dict:
    return {
        "repo": r.repo, "root": Path(r.root).name, "commit": r.commit, "scan_date": r.scan_date, "tool_version": r.tool_version,
        "files_scanned": r.files_scanned, "skipped": r.skipped, "score": r.score, "score_parts": r.score_parts,
        "effort_points": r.effort_points, "effort_tier": r.effort_tier,
        "decision_sites": [{"file": s.file, "function": s.function, "algorithm": s.algorithm, "status": s.status,
                            "points": s.points, "reasons": s.reasons, "findings": [f.fid for f in s.findings]}
                           for s in r.sites],
        "dependencies": [vars(d) for d in r.dependencies],
        "findings": [f.to_dict() for f in r.findings],
    }
