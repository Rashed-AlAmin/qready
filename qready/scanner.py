"""Run every detector over a checkout and build a ScanResult."""

from __future__ import annotations

import datetime as dt
import posixpath
import re
import subprocess
from pathlib import Path

from . import __version__, algorithms
from .deps import parse_manifest
from .detect_code import scan_python, scan_text
from .detect_files import scan_embedded_pem, scan_key_file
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


EC_SPECIFIC = {"ECDSA", "ECDH"}
GO_DIRECTIVE = re.compile(r"^go\s+(\d+)\.(\d+)", re.M)


def _go_module_info(text: str) -> tuple[tuple[int, int] | None, bool]:
    m = GO_DIRECTIVE.search(text)
    return ((int(m.group(1)), int(m.group(2))) if m else None), ("tlsmlkem=0" in text)


def apply_go_tls_default(findings, gomods: dict, go_file_flags: dict):
    """Annotate `tls.Config{}` literals in Go >= 1.24 modules: their default key exchange is hybrid PQ.

    Not downgraded when the module or file sets tlsmlkem=0, or the file sets CurvePreferences anywhere.
    """
    for f in findings:
        if f.rule_id != "go-tls-default":
            continue
        d = posixpath.dirname(f.file)
        info = None
        while True:
            if d in gomods:
                info = gomods[d]
                break
            if not d:
                break
            d = posixpath.dirname(d)
        if info is None or info[0] is None:
            f.agility_reason += " No go.mod `go` directive found, so the Go version (and its TLS default) is unknown."
            continue
        (major, minor), mlkem_off = info
        file_off, sets_curves = go_file_flags.get(f.file, (False, False))
        version = f"go {major}.{minor}"
        if (major, minor) < (1, 24):
            f.agility_reason += f" go.mod says {version}: before 1.24 the default key exchange is classical."
        elif mlkem_off or file_off:
            f.agility_reason += f" go.mod says {version}, but tlsmlkem=0 turns the hybrid default off."
        elif sets_curves:
            f.agility_reason += f" go.mod says {version}, but this file sets CurvePreferences, which replaces the default."
        else:
            f.algorithm = "TLS-default-hybrid"
            f.primitive, f.status = algorithms.lookup("TLS-default-hybrid")
            f.agility_reason += f" go.mod says {version}: the default includes hybrid X25519MLKEM768."


PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]+-----")
PEM_END = re.compile(r"-----END [A-Z0-9 ]+-----")


def redact_pem(lines: list[str]) -> list[str]:
    """Blank the body lines of PEM blocks so no key material reaches snippets or context."""
    out, inside = [], False
    for line in lines:
        if PEM_BEGIN.search(line) and not PEM_END.search(line):
            inside = True
            out.append(line[:PEM_BEGIN.search(line).end()])
            continue
        if inside:
            if PEM_END.search(line):
                inside = False
                out.append("[key material redacted]" + line[line.index("-----END"):])
            else:
                out.append("[key material redacted]")
            continue
        if PEM_BEGIN.search(line):  # one-line PEM with \n escapes inside a string
            out.append(line.split("-----BEGIN")[0] + "[PEM block redacted]")
            continue
        out.append(line)
    return out


def scan(root: str | Path, rules=None, repo: str = "") -> ScanResult:
    root = Path(root).resolve()
    rules = rules if rules is not None else load_rules()
    findings, deps, n = [], [], 0
    gomods, go_file_flags = {}, {}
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
                if Path(rel).name == "go.mod":
                    gomods[posixpath.dirname(rel)] = _go_module_info(text)
                found = []
                if rel.lower().endswith(("pyproject.toml",)):
                    found = scan_text(text, rel, "toml", rules, "config")
            elif language == "go":
                go_file_flags[rel] = ("tlsmlkem=0" in text, "CurvePreferences" in text)
                found = scan_text(text, rel, language, rules, kind)
            elif language == "python":
                found = scan_python(text, rel, rules)
            elif language == "json" and '"kty"' in text:
                found = scan_key_file(data, rel) + scan_text(text, rel, language, rules, kind)
            else:
                found = scan_text(text, rel, language, rules, kind)
            if kind in ("code", "config") and "-----BEGIN" in text:
                found += scan_embedded_pem(data, rel)
        if not found:
            continue
        if lines and "-----BEGIN" in text:
            lines = redact_pem(lines)
            for f in found:
                if 0 < f.line <= len(lines) and f.source != "key-file":
                    f.snippet = lines[f.line - 1].strip()[:200]
        head = "\n".join(lines[:5]) if lines else ""
        owner, reason = classify_owner(rel, head)
        seen = set()
        specific = {(f.line) for f in found if f.algorithm in EC_SPECIFIC}
        # parsed key material wins a tie: it carries the real key size
        for f in sorted(found, key=lambda f: (f.line, f.source != "key-file", f.rule_id)):
            if f.algorithm == "EC" and f.line in specific:
                continue  # `ecdsa.GenerateKey(elliptic.P256(), ...)` is one ECDSA finding, not EC + ECDSA
            key = (f.line, f.algorithm)
            if key in seen:
                continue  # one finding per (line, algorithm), whichever rule fired first
            seen.add(key)
            findings.append(triage_finding(f, lines, owner, reason))
    apply_go_tls_default(findings, gomods, go_file_flags)
    for f in findings:
        f.nist = algorithms.nist_note(f.algorithm, f.status, f.weak_key)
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
