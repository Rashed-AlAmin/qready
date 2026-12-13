"""Draw a stratified random sample of findings for hand labelling (DESIGN.md 8, day 3).

Writes two files:
- <out>.csv      the labelling sheet. Shows the claimed algorithm and code context; hides the tool's
                 role/owner/agility verdicts so the role label is blind.
- <key_dir>/<name>.key.csv  the tool's verdicts, joined later by sample_id. Kept in a separate,
                 git-ignored folder (default work/labelling-keys/) so it never sits next to the blind sheet.
"""

from __future__ import annotations

import csv
import json
import random
from collections import defaultdict
from pathlib import Path

SHEET_FIELDS = ["sample_id", "repo", "file", "line", "language", "claimed_algorithm", "context",
                "algorithm_correct", "role_label", "notes"]
KEY_FIELDS = ["sample_id", "finding_id", "repo", "commit", "rule_id", "algorithm", "status", "owner", "role",
              "agility", "persisted"]


def load_findings(paths: list[str]) -> list[dict]:
    rows = []
    for p in paths:
        doc = json.loads(Path(p).read_text())
        for f in doc["findings"]:
            f = dict(f)
            f["repo"], f["commit"] = doc.get("repo", ""), doc.get("commit", "")
            rows.append(f)
    return rows


def stratified_sample(findings: list[dict], n: int, seed: int, owners=("first-party",)) -> list[dict]:
    pool = [f for f in findings if not owners or f["owner"] in owners]
    strata = defaultdict(list)
    for f in pool:
        strata[(f["language"], f["status"])].append(f)
    rng = random.Random(seed)
    for k in sorted(strata):
        strata[k].sort(key=lambda f: f["id"] + f["repo"])
        rng.shuffle(strata[k])
    if n >= len(pool):
        picked = [f for k in sorted(strata) for f in strata[k]]
    else:
        # proportional allocation, at least 1 per stratum, largest remainders fill the rest
        total = len(pool)
        alloc = {k: max(1, int(n * len(v) / total)) for k, v in strata.items()}
        while sum(alloc.values()) > n:
            k = max(alloc, key=lambda k: alloc[k])
            alloc[k] -= 1
        rema = sorted(strata, key=lambda k: -(n * len(strata[k]) / total - int(n * len(strata[k]) / total)))
        i = 0
        while sum(alloc.values()) < n and i < 10 * len(rema):
            k = rema[i % len(rema)]
            if alloc[k] < len(strata[k]):
                alloc[k] += 1
            i += 1
        picked = [f for k in sorted(strata) for f in strata[k][:alloc[k]]]
    rng.shuffle(picked)
    return picked


DEFAULT_KEY_DIR = "work/labelling-keys"


def key_path(sheet: str | Path, key_dir: str | Path = DEFAULT_KEY_DIR) -> Path:
    return Path(key_dir) / (Path(sheet).stem + ".key.csv")


def write_sheet(picked: list[dict], out: str, key_dir: str | Path = DEFAULT_KEY_DIR) -> tuple[Path, Path]:
    out = Path(out)
    sheet = out if out.suffix == ".csv" else out.with_suffix(".csv")
    key = key_path(sheet, key_dir)
    if key.resolve().parent == sheet.resolve().parent:
        raise ValueError("the answer key must not sit next to the blind sheet: choose another --key-dir")
    sheet.parent.mkdir(parents=True, exist_ok=True)
    key.parent.mkdir(parents=True, exist_ok=True)
    with open(sheet, "w", newline="") as fh, open(key, "w", newline="") as kh:
        sw, kw = csv.DictWriter(fh, SHEET_FIELDS), csv.DictWriter(kh, KEY_FIELDS)
        sw.writeheader()
        kw.writeheader()
        for i, f in enumerate(picked, 1):
            sid = f"S{i:03d}"
            sw.writerow({"sample_id": sid, "repo": f["repo"], "file": f["file"], "line": f["line"],
                         "language": f["language"], "claimed_algorithm": f["algorithm"], "context": f.get("context") or f["snippet"],
                         "algorithm_correct": "", "role_label": "", "notes": ""})
            kw.writerow({"sample_id": sid, "finding_id": f["id"], "repo": f["repo"], "commit": f["commit"],
                         "rule_id": f["rule_id"], "algorithm": f["algorithm"], "status": f["status"], "owner": f["owner"],
                         "role": f["role"], "agility": f["agility"], "persisted": f["persisted"]})
    return sheet, key
