"""Human-readable Markdown report."""

from __future__ import annotations

from collections import Counter

from ..model import ScanResult

DEADLINES = [
    ("RSA, ECDSA, EdDSA signatures", "Deprecated after 2030", "Disallowed after 2035", "IR 8547 Table 2"),
    ("DH / ECDH / RSA key establishment", "Deprecated after 2030", "Disallowed after 2035", "IR 8547 Table 4"),
    ("SHA-1", "Deprecated now", "Disallowed in FIPS modules after 2030", "IR 8547 footnote 4"),
    ("Three-key TDEA (3DES) encryption", "Deprecated through 2023", "Disallowed after 2023", "SP 800-131A Rev. 2, Table 1"),
]


def _esc(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def to_markdown(r: ScanResult, top: int = 10) -> str:
    st = Counter(f.status for f in r.findings)
    ow = Counter(f.owner for f in r.findings)
    p = r.score_parts
    out = [f"# qready report: {r.repo}", ""]
    meta = f"Scanned {r.scan_date} with qready {r.tool_version}. Files scanned: {r.files_scanned}."
    if r.commit:
        meta += f" Commit `{r.commit}`."
    out += [meta, ""]
    out += ["## Summary", "",
            f"- **Readiness score: {r.score}/100** (higher is more quantum-ready)",
            f"- **Effort tier: {r.effort_tier}** ({r.effort_points} points over {len(r.sites)} decision sites). "
            "This is a triage, not an estimate of hours.",
            f"- Findings: {len(r.findings)} total. By status: " + ", ".join(f"{k} {v}" for k, v in sorted(st.items())) + ".",
            "- By owner: " + ", ".join(f"{k} {v}" for k, v in sorted(ow.items())) + ". Only first-party findings count toward effort and score.",
            ""]
    out += ["## How the score was built", "",
            "| Part | Value |", "|---|---|",
            f"| Start | 100 |",
            f"| Exposure penalty (Shor-broken effort points: {p['shor_points']}) | -{p['exposure_penalty']} |",
            f"| Legacy penalty ({p['legacy_sites']} security-role MD5/SHA-1/3DES/RC4/DSA sites or weak keys) | -{p['legacy_penalty']} |",
            f"| PQ credit ({p['pq_sites']} first-party PQ/hybrid sites) | +{p['pq_credit']} |",
            f"| **Score** | **{r.score}** |", "",
            f"Formula: `{p['formula']}`", ""]
    out += [f"## Top {top} decision sites (first-party work)", ""]
    if not r.sites:
        out += ["No first-party decision sites. Nothing to migrate in this repo's own code.", ""]
    else:
        out += ["| Points | Algorithm | File | Function | Why |", "|---|---|---|---|---|"]
        for s in r.sites[:top]:
            f = s.findings[0]
            why = "; ".join(s.reasons) + f". Agility: {f.agility_reason}."
            if any(x.persisted for x in s.findings):
                why += " " + next(x.persisted_reason for x in s.findings if x.persisted) + "."
            out.append(f"| {s.points} | {s.algorithm} | `{_esc(s.file)}:{f.line}` | `{_esc(s.function)}` | {_esc(why)} |")
        out.append("")
    if r.dependencies:
        out += ["## Crypto libraries in manifests", ""]
        out += [f"- `{d.name}` {d.version} ({d.ecosystem}, `{d.manifest}`)" for d in r.dependencies]
        out.append("")
    out += ["## NIST IR 8547 deadlines", "",
            "| Algorithm family | Deprecated | Disallowed | Source |", "|---|---|---|---|"]
    out += [f"| {a} | {b} | {c} | {d} |" for a, b, c, d in DEADLINES]
    out += ["", "Sources: NIST IR 8547 (final, Oct 2026), https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf ; "
            "NIST SP 800-131A Rev. 2 (Mar 2019), https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf", ""]
    out += ["## Limits", "",
            "- Pattern and AST matching, not data-flow analysis. A finding means the code names the algorithm, not that the path runs.",
            "- Precision is measured only on a 50-finding one-repo pilot so far. Do not read the counts as exact.",
            "- Source code only. Live TLS/SSH endpoints are not scanned.", ""]
    return "\n".join(out)
