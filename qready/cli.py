"""Command line: qready scan | study | sample | precision | rules."""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path

from . import __version__


def _write_all(r, rules, out: Path):
    from .outputs.cbom import to_cbom
    from .outputs.markdown import to_markdown
    from .outputs.sarif import to_sarif
    from .outputs.tabular import CSV_FIELDS, csv_row, to_json
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text(to_markdown(r))
    (out / "cbom.json").write_text(json.dumps(to_cbom(r), indent=1))
    (out / "sarif.json").write_text(json.dumps(to_sarif(r, rules), indent=1))
    (out / "findings.json").write_text(json.dumps(to_json(r), indent=1))
    with open(out / "summary.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, CSV_FIELDS)
        w.writeheader()
        w.writerow(csv_row(r))


def cmd_scan(a):
    from .outputs.cbom import to_cbom
    from .outputs.markdown import to_markdown
    from .outputs.sarif import to_sarif
    from .outputs.tabular import CSV_FIELDS, csv_row, to_json
    from .rules import load_rules
    from .scanner import scan
    if not Path(a.path).is_dir():
        print(f"qready: {a.path} is not a directory", file=sys.stderr)
        return 2
    rules = load_rules()
    r = scan(a.path, rules=rules, repo=a.repo or "")
    if a.output:
        _write_all(r, rules, Path(a.output))
        print(f"Wrote report.md, cbom.json, sarif.json, findings.json, summary.csv to {a.output}")
        print(f"Score {r.score}/100, effort tier {r.effort_tier}, {len(r.findings)} findings, {len(r.sites)} decision sites.")
        return 0
    if a.format == "md":
        print(to_markdown(r, top=a.top))
    elif a.format == "json":
        print(json.dumps(to_json(r), indent=1))
    elif a.format == "cbom":
        print(json.dumps(to_cbom(r), indent=1))
    elif a.format == "sarif":
        print(json.dumps(to_sarif(r, rules), indent=1))
    elif a.format == "csv":
        buf = io.StringIO()
        w = csv.DictWriter(buf, CSV_FIELDS)
        w.writeheader()
        w.writerow(csv_row(r))
        print(buf.getvalue(), end="")
    return 0


def cmd_study(a):
    from .study import run_study
    path = run_study(a.repos, a.output, a.workdir)
    print(f"Study CSV: {path}")
    return 0


def cmd_sample(a):
    from .sample import load_findings, stratified_sample, write_sheet
    findings = load_findings(a.findings)
    owners = () if a.all_owners else ("first-party",)
    picked = stratified_sample(findings, a.n, a.seed, owners)
    sheet, key = write_sheet(picked, a.output, a.key_dir)
    pool = sum(1 for f in findings if not owners or f["owner"] in owners)
    print(f"Sampled {len(picked)} of {pool} findings (seed {a.seed}).")
    print(f"Label this file: {sheet}")
    print(f"Tool verdicts (do not open while labelling): {key}")
    return 0


def cmd_precision(a):
    from .precision import compute, format_report
    from .sample import key_path
    key = a.key or str(key_path(a.sheet, a.key_dir))
    print(format_report(compute(a.sheet, key)))
    return 0


def cmd_rules(a):
    from .rules import load_rules
    for r in load_rules():
        print(f"{r.id:<26} {','.join(sorted(r.languages)):<24} {r.description}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="qready", description="Post-quantum readiness scanner for source code.")
    p.add_argument("--version", action="version", version=f"qready {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a local checkout")
    s.add_argument("path")
    s.add_argument("-f", "--format", choices=["md", "json", "cbom", "sarif", "csv"], default="md",
                   help="what to print to stdout (default md)")
    s.add_argument("-o", "--output", help="write all formats into this directory instead")
    s.add_argument("--repo", help="name to show in reports (default: folder name)")
    s.add_argument("--top", type=int, default=10, help="decision sites to list in the Markdown report")
    s.set_defaults(func=cmd_scan)

    st = sub.add_parser("study", help="clone, scan and delete each repo in a list (one at a time)")
    st.add_argument("repos", help="text file: one `owner/repo [sha]` per line")
    st.add_argument("-o", "--output", required=True)
    st.add_argument("--workdir", default="work/study")
    st.set_defaults(func=cmd_study)

    sa = sub.add_parser("sample", help="draw a stratified sample of findings for hand labelling")
    sa.add_argument("findings", nargs="+", help="findings.json files from `qready scan -o` or `qready study`")
    sa.add_argument("-n", type=int, default=200)
    sa.add_argument("--seed", type=int, default=2026)
    sa.add_argument("-o", "--output", required=True, help="sheet path, e.g. labelling/sheet.csv")
    sa.add_argument("--key-dir", default="work/labelling-keys",
                    help="where the answer key goes (default work/labelling-keys, git-ignored)")
    sa.add_argument("--all-owners", action="store_true", help="include test/vendored/docs findings too")
    sa.set_defaults(func=cmd_sample)

    pr = sub.add_parser("precision", help="compute precision from a labelled sheet")
    pr.add_argument("sheet")
    pr.add_argument("--key", help="key file (default: <key-dir>/<sheet name>.key.csv)")
    pr.add_argument("--key-dir", default="work/labelling-keys")
    pr.set_defaults(func=cmd_precision)

    ru = sub.add_parser("rules", help="list detection rules")
    ru.set_defaults(func=cmd_rules)

    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
