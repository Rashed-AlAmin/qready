"""SARIF 2.1.0: one result per finding. Lets GitHub Code Scanning show the findings."""

from __future__ import annotations

from .. import __version__
from ..model import LEGACY_WEAK, PQ_READY, SHOR_BROKEN, ScanResult

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def level_for(f) -> str:
    if f.owner != "first-party" or f.status == PQ_READY:
        return "note"
    if f.status == LEGACY_WEAK and f.role == "security":
        return "error"
    if f.status == SHOR_BROKEN:
        return "warning"
    return "note"


def to_sarif(r: ScanResult, rules) -> dict:
    descs = {ru.id: ru.description for ru in rules}
    used = sorted({f.rule_id for f in r.findings})
    rule_objs = [{"id": rid, "shortDescription": {"text": descs.get(rid) or rid.replace("-", " ")},
                  "helpUri": "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf"} for rid in used]
    index = {rid: i for i, rid in enumerate(used)}
    results = []
    for f in r.findings:
        msg = f"{f.algorithm} ({f.status}). {f.nist}. Owner: {f.owner}; role: {f.role}; agility: {f.agility}."
        results.append({
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": level_for(f),
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                "region": {"startLine": max(1, f.line)}}}],
            "properties": {"algorithm": f.algorithm, "status": f.status, "owner": f.owner, "role": f.role,
                           "agility": f.agility, "persisted": f.persisted, "function": f.function},
        })
    run = {"tool": {"driver": {"name": "qready", "version": __version__, "rules": rule_objs}},
           "results": results}
    if r.commit and "/" in r.repo:
        run["versionControlProvenance"] = [{"repositoryUri": f"https://github.com/{r.repo}", "revisionId": r.commit}]
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [run]}
