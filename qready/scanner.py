"""Run every detector over a checkout and build a ScanResult."""

from __future__ import annotations

import datetime as dt
import subprocess
from pathlib import Path

from . import __version__
from .deps import parse_manifest
from .detect_code import scan_python, scan_text
from .detect_files import scan_key_file
from .model import ScanResult
from .rules import load_rules
from .triage import group_sites, readiness_score, tier_for, triage_finding
from .walker import classify_owner, iter_files


def git_commit(root: Path) -> str:
    try:
        r = subprocess.run(["git", "-C", str(root), "rev-parse", "--show-toplevel", "HEAD"],
                           capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            return ""
        top, sha = r.stdout.split()[:2]
        # Only report a SHA when the scan root is the repo itself, not a folder inside another repo.
        return sha if Path(top).resolve() == root else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def scan(root: str | Path, rules=None, repo: str = "") -> ScanResult:
    root = Path(root).resolve()
    rules = rules if rules is not None else load_rules()
    findings, deps, n = [], [], 0
    for path, rel, kind, language in iter_files(root):
        n += 1
        data = path.read_bytes()
        if kind == "key":
            found = scan_key_file(data, rel)
            lines = []
        else:
            text = data.decode("utf-8", errors="replace")
            lines = text.split("\n")
            if kind == "manifest":
                deps += parse_manifest(Path(rel).name, text, rel)
                found = []
                if rel.lower().endswith(("pyproject.toml",)):
                    found = scan_text(text, rel, "toml", rules, "config")
            elif language == "python":
                found = scan_python(text, rel, rules)
            elif language == "json" and '"kty"' in text:
                found = scan_key_file(data, rel) + scan_text(text, rel, language, rules, kind)
            else:
                found = scan_text(text, rel, language, rules, kind)
        if not found:
            continue
        head = "\n".join(lines[:5]) if lines else ""
        owner, reason = classify_owner(rel, head)
        seen = set()
        for f in sorted(found, key=lambda f: (f.line, f.rule_id)):
            key = (f.line, f.algorithm)
            if key in seen:
                continue  # one finding per (line, algorithm), whichever rule fired first
            seen.add(key)
            findings.append(triage_finding(f, lines, owner, reason))
    findings.sort(key=lambda f: (f.file, f.line, f.algorithm))
    sites = group_sites(findings)
    points = round(sum(s.points for s in sites), 1)
    score, parts = readiness_score(sites, findings)
    return ScanResult(
        root=str(root), tool_version=__version__, scan_date=dt.date.today().isoformat(),
        files_scanned=n, findings=findings, dependencies=deps, sites=sites,
        effort_points=points, effort_tier=tier_for(points), score=score, score_parts=parts,
        commit=git_commit(root), repo=repo or root.name, skipped=dict(getattr(iter_files, "last_skipped", {})),
    )
