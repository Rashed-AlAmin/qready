"""Batch runner for the repo study (DESIGN.md 8, day 3).

One repo at a time: shallow fetch at a pinned SHA (or the default branch head), scan,
write outputs, append a CSV row, delete the clone. Re-running skips repos already in the CSV.
"""

from __future__ import annotations

import csv
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

from .outputs.cbom import to_cbom
from .outputs.markdown import to_markdown
from .outputs.sarif import to_sarif
from .outputs.tabular import CSV_FIELDS, csv_row, to_json
from .rules import load_rules
from .scanner import scan


def parse_repos(text: str) -> list[tuple[str, str, str]]:
    """Lines: `owner/repo [sha]` or `<url-or-path> [sha]`. Returns (name, url, sha)."""
    out = []
    for raw in text.splitlines():
        line = raw.split("#")[0].strip()
        if not line:
            continue
        parts = line.split()
        target, sha = parts[0], (parts[1] if len(parts) > 1 else "")
        if "://" in target or target.startswith(("/", ".", "~")):
            url = target
            name = re.sub(r"\.git$", "", target.rstrip("/").split("/")[-1])
        else:
            url, name = f"https://github.com/{target}.git", target
        out.append((name, url, sha))
    return out


def _git(args, cwd=None, timeout=900):
    r = subprocess.run(["git"] + args, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {r.stderr.strip()[:400]}")
    return r.stdout.strip()


def fetch(url: str, sha: str, dest: Path) -> str:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    _git(["init", "-q"], cwd=dest)
    _git(["remote", "add", "origin", url], cwd=dest)
    _git(["-c", "protocol.version=2", "fetch", "-q", "--depth", "1", "--no-tags", "--filter=blob:limit=1m",
          "origin", sha or "HEAD"], cwd=dest)
    _git(["checkout", "-q", "FETCH_HEAD"], cwd=dest)
    return _git(["rev-parse", "HEAD"], cwd=dest)


def run_study(repos_file: str, out_dir: str, work_dir: str, log=print) -> Path:
    out, work = Path(out_dir), Path(work_dir)
    out.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    csv_path, fail_path = out / "study.csv", out / "failures.csv"
    done = set()
    if csv_path.exists():
        with open(csv_path, newline="") as fh:
            done = {r["repo"] for r in csv.DictReader(fh)}
    rules = load_rules()
    for name, url, sha in parse_repos(Path(repos_file).read_text()):
        if name in done:
            log(f"skip {name} (already in {csv_path})")
            continue
        safe = name.replace("/", "__")
        dest = work / safe
        try:
            log(f"fetch {name} {sha or '(default branch)'}")
            commit = fetch(url, sha, dest)
            r = scan(dest, rules=rules, repo=name)
            r.commit = commit
            rdir = out / safe
            rdir.mkdir(exist_ok=True)
            (rdir / "report.md").write_text(to_markdown(r))
            (rdir / "cbom.json").write_text(json.dumps(to_cbom(r), indent=1))
            (rdir / "sarif.json").write_text(json.dumps(to_sarif(r, rules), indent=1))
            (rdir / "findings.json").write_text(json.dumps(to_json(r), indent=1))
            new = not csv_path.exists()
            with open(csv_path, "a", newline="") as fh:
                w = csv.DictWriter(fh, CSV_FIELDS)
                if new:
                    w.writeheader()
                w.writerow(csv_row(r))
            log(f"done {name}: {len(r.findings)} findings, tier {r.effort_tier}, score {r.score}")
        except Exception as e:  # keep going: one bad repo must not stop the batch
            new = not fail_path.exists()
            with open(fail_path, "a", newline="") as fh:
                w = csv.writer(fh)
                if new:
                    w.writerow(["repo", "error"])
                w.writerow([name, str(e)[:500]])
            print(f"FAIL {name}: {e}", file=sys.stderr)
        finally:
            shutil.rmtree(dest, ignore_errors=True)
    return csv_path
