"""The daily brief: what to fix first, why, and what changed since the last run."""
import json
from datetime import date
from pathlib import Path

from .engine import TIERS, Finding

MEANING = {"Act": "fix or mitigate now", "Attend": "fix this week", "Track*": "fix this month, watch closely",
           "Track": "normal patch cycle"}


def load_state(path) -> dict:
    path = Path(path)
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def save_state(path, findings: list[Finding]) -> None:
    Path(path).write_text(json.dumps({f.key: f.tier for f in findings}, indent=1, sort_keys=True), encoding="utf-8")


def _change(f: Finding, previous: dict | None) -> str:
    if previous is None:
        return ""
    if f.key not in previous:
        return "NEW"
    return "" if previous[f.key] == f.tier else f"was {previous[f.key]}"


def render(findings: list[Finding], problems: list[str], previous: dict | None = None,
           kev_version: str | None = None, today: date | None = None) -> str:
    today = today or date.today()
    counts = {tier: sum(1 for f in findings if f.tier == tier) for tier in TIERS}
    out = [f"# Vulnerability brief, {today.isoformat()}", ""]
    out.append(" | ".join(f"**{tier}**: {counts[tier]}" for tier in TIERS))
    out.append("")
    if kev_version:
        out += [f"CISA KEV catalog version {kev_version}.", ""]
    if problems:
        out += ["> **Data gaps in this run.** Decisions below were made without the missing data:"]
        out += [f"> - {p}" for p in sorted(set(problems))] + [""]

    if previous is not None:
        changed = [f for f in findings if _change(f, previous)]
        resolved = sorted(set(previous) - {f.key for f in findings})
        out += ["## Changed since the last run", ""]
        if not changed and not resolved:
            out += ["Nothing changed.", ""]
        for f in changed:
            out.append(f"- **{f.tier}** {f.cve} on {f.asset} ({_change(f, previous)})")
        for key in resolved:
            asset, cve = key.split("|")
            out.append(f"- No longer listed: {cve} on {asset}")
        out.append("")

    if not findings:
        out += ["No matching vulnerabilities.", ""]
    for tier in TIERS:
        rows = [f for f in findings if f.tier == tier]
        if not rows:
            continue
        out += [f"## {tier}: {MEANING[tier]}", "",
                "| Asset | CVE | Vulnerability | Why | Fix by | Owner | Match |", "|---|---|---|---|---|---|---|"]
        for f in rows:
            name = (f.name or "").replace("|", "/")
            out.append(f"| {f.asset} | {f.cve} | {name} | {'; '.join(f.reasons)} | {f.due} | {f.owner or '-'} | {f.match_label} |")
        out.append("")
    out += ["---", "Rules: `Act` = exploited in the wild and the asset is internet-facing, high-criticality, or the flaw is "
            "used by ransomware. `Attend` = exploited elsewhere, or very likely to be (EPSS at least 50%) on an "
            "internet-facing asset. `Track*` = elevated likelihood, a public proof-of-concept, or CVSS 9+ on an "
            "internet-facing asset. `Track` = everything else.",
            "Match: a product match is not a version check, and a confirmed version still says nothing about whether "
            "the conditions the exploit needs hold on that asset. Record what you checked in the findings file's "
            "`conditions` column (met or not-met).", ""]
    return "\n".join(out)
