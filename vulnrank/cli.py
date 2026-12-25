"""Command line: vulnrank run --inventory inventory.yaml [--findings findings.csv]"""
import argparse
import json
import sys
from pathlib import Path

from .brief import load_state, render, save_state
from .dashboard import render_html
from .engine import load_findings, load_inventory, prioritize
from .sources import Sources


def main(argv=None):
    parser = argparse.ArgumentParser(prog="vulnrank", description="Daily vulnerability prioritization brief.")
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run")
    r.add_argument("--inventory", required=True, help="YAML asset inventory")
    r.add_argument("--findings", help="scanner export: CSV with 'asset' and 'cve' columns, "
                   "and an optional 'conditions' column (met or not-met)")
    r.add_argument("--since-days", type=int, default=30, help="also match KEV entries added in the last N days")
    r.add_argument("--out", default="brief.md")
    r.add_argument("--html", dest="html_out", help="also write a dashboard: one HTML file you open in a browser")
    r.add_argument("--json", dest="json_out", help="also write the ranked findings as JSON")
    r.add_argument("--state", help="file that remembers the last run, to report what changed")
    r.add_argument("--cache", default=".vulnrank_cache")
    r.add_argument("--fail-on-act", action="store_true", help="exit with status 2 if anything is in the Act tier")
    args = parser.parse_args(argv)

    sources = Sources(args.cache)
    inventory = load_inventory(args.inventory)
    scanner = load_findings(args.findings) if args.findings else None
    unknown = sorted({row[0] for row in scanner or []} - {a["name"] for a in inventory})
    if unknown:
        sources.problems.append(f"Findings for assets missing from the inventory were skipped: {', '.join(unknown)}")
    findings = prioritize(inventory, sources, scanner, args.since_days)
    previous = load_state(args.state) if args.state and Path(args.state).exists() else None
    Path(args.out).write_text(render(findings, sources.problems, previous, sources.kev().get("_version")), encoding="utf-8")
    if args.html_out:
        Path(args.html_out).write_text(render_html(findings, sources.problems, previous, sources.kev().get("_version")),
                                       encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps([f.as_dict() for f in findings], indent=1), encoding="utf-8")
    if args.state:
        save_state(args.state, findings)
    act = sum(1 for f in findings if f.tier == "Act")
    print(f"{len(findings)} findings, {act} in Act. Brief written to {args.out}."
          + (f" Dashboard written to {args.html_out}." if args.html_out else ""))
    for problem in sorted(set(sources.problems)):
        print(f"warning: {problem}", file=sys.stderr)
    return 2 if act and args.fail_on_act else 0


if __name__ == "__main__":
    sys.exit(main())
