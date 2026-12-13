"""Compute precision from a hand-labelled sheet (made by `qready sample`).

algorithm_correct: Y if the code really uses the claimed algorithm family at that line, N if not.
role_label: security / non-security / unclear (the labeller's own call, made blind).
Blank cells are unlabelled and are skipped. No labels -> no number.
"""

from __future__ import annotations

import csv
import math
from collections import defaultdict

YES, NO = {"y", "yes", "1", "true", "right", "r"}, {"n", "no", "0", "false", "wrong", "w"}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def _read(path):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


def compute(sheet_path: str, key_path: str) -> dict:
    sheet, key = _read(sheet_path), {r["sample_id"]: r for r in _read(key_path)}
    rows = []
    for s in sheet:
        k = key.get(s["sample_id"])
        if k is None:
            raise ValueError(f"{s['sample_id']} missing from key file")
        rows.append((s, k))
    algo = [(s, k, s["algorithm_correct"].strip().lower()) for s, k in rows]
    labelled = [(s, k, v in YES) for s, k, v in algo if v in YES | NO]
    bad = [s["sample_id"] for s, k, v in algo if v and v not in YES | NO]

    def summarise(items):
        n, ok = len(items), sum(1 for x in items if x)
        lo, hi = wilson(ok, n)
        return {"n": n, "correct": ok, "precision": (ok / n) if n else None, "ci95": (lo, hi) if n else None}

    by = {"overall": summarise([c for _, _, c in labelled])}
    for dim in ("language", "status", "rule_id"):
        groups = defaultdict(list)
        for s, k, c in labelled:
            groups[s.get(dim) or k.get(dim)].append(c)
        by[dim] = {g: summarise(v) for g, v in sorted(groups.items())}

    role_rows = [(k["role"], s["role_label"].strip().lower()) for s, k in rows
                 if s["role_label"].strip().lower() in {"security", "non-security", "unclear"}]
    tool_sec = [h for t, h in role_rows if t == "security"]
    role = {
        "n": len(role_rows),
        "agreement": (sum(1 for t, h in role_rows if t == h) / len(role_rows)) if role_rows else None,
        "security_calls": len(tool_sec),
        "security_precision": (sum(1 for h in tool_sec if h == "security") / len(tool_sec)) if tool_sec else None,
    }
    return {"total_rows": len(rows), "labelled": len(labelled), "invalid_labels": bad, "algorithm": by, "role": role}


def format_report(res: dict) -> str:
    out = [f"Rows in sheet: {res['total_rows']}. Labelled for algorithm: {res['labelled']}."]
    if res["invalid_labels"]:
        out.append(f"Unreadable algorithm_correct values (use Y or N): {', '.join(res['invalid_labels'])}")
    if res["labelled"] == 0:
        out.append("No labelled rows yet, so there is no precision number. Fill the algorithm_correct column (Y/N).")
        return "\n".join(out)

    def line(name, s):
        lo, hi = s["ci95"]
        return f"  {name:<28} {s['correct']:>4}/{s['n']:<4} = {s['precision']:.1%}  (95% Wilson CI {lo:.1%} - {hi:.1%})"

    out.append("Algorithm precision:")
    out.append(line("overall", res["algorithm"]["overall"]))
    for dim in ("language", "status", "rule_id"):
        out.append(f"By {dim}:")
        out += [line(g, s) for g, s in res["algorithm"][dim].items()]
    r = res["role"]
    if r["n"]:
        out.append(f"Role: {r['n']} rows labelled; tool agrees with you on {r['agreement']:.1%}.")
        if r["security_precision"] is not None:
            out.append(f"  When the tool says 'security' ({r['security_calls']} rows), you agree {r['security_precision']:.1%}.")
    else:
        out.append("Role: no rows labelled yet.")
    if res["labelled"] < 30:
        out.append("Warning: fewer than 30 labelled rows. The interval is wide; do not publish this as the headline number.")
    return "\n".join(out)
