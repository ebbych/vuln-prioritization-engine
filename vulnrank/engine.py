"""Matching, decision rules and ranking.

The decision is a small, readable rule table in the spirit of SSVC (Stakeholder-Specific
Vulnerability Categorization): it asks whether a flaw is being exploited, how exposed the asset
is and how much the asset matters, then gives one of four actions. It is not CISA's official
decision tree. Every result carries the reasons that produced it.
"""
import csv
import re
from dataclasses import asdict, dataclass, field
from datetime import date, timedelta
from pathlib import Path

import yaml

TIERS = ["Act", "Attend", "Track*", "Track"]
DEFAULT_SLA_DAYS = {"Act": 2, "Attend": 7, "Track*": 30, "Track": 90}
CRITICALITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}
EPSS_HIGH, EPSS_ELEVATED = 0.5, 0.1

# How far a finding has been confirmed on the asset. KEV, EPSS and SSVC describe the CVE in the world,
# so even a confirmed version may not be exploitable on this host (a needed feature or setting may be off).
MATCH_LABELS = {
    "product": "Product match only; check version",
    "version": "Version confirmed (scanner); exploit conditions not checked",
    "conditions-met": "Version confirmed; exploit conditions checked and met",
    "conditions-not-met": "Version confirmed; exploit conditions checked and not met",
}
CONDITIONS = {"": "version", "met": "conditions-met", "not-met": "conditions-not-met"}


@dataclass
class Finding:
    asset: str
    cve: str
    origin: str                      # "scanner" (confirmed on the asset) or "kev-match" (product match, version unchecked)
    match: str = "product"           # a key of MATCH_LABELS
    product: str = ""
    exposure: str = "internal"
    criticality: str = "medium"
    owner: str = ""
    name: str = ""
    in_kev: bool = False
    kev_added: str | None = None
    kev_due: str | None = None
    ransomware: bool = False
    epss: float | None = None
    epss_percentile: float | None = None
    cvss: float | None = None
    exploitation: str | None = None
    automatable: str | None = None
    technical_impact: str | None = None
    tier: str = "Track"
    due: str = ""
    reasons: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.asset}|{self.cve}"

    @property
    def match_label(self) -> str:
        return MATCH_LABELS[self.match]

    def as_dict(self) -> dict:
        return {**asdict(self), "match_label": self.match_label}


def load_inventory(path: str | Path) -> list[dict]:
    assets = yaml.safe_load(Path(path).read_text(encoding="utf-8"))["assets"]
    for asset in assets:
        asset.setdefault("exposure", "internal")
        asset.setdefault("criticality", "medium")
        if asset["exposure"] not in ("internet", "internal"):
            raise ValueError(f"{asset['name']}: exposure must be 'internet' or 'internal'")
        if asset["criticality"] not in CRITICALITY:
            raise ValueError(f"{asset['name']}: criticality must be one of {list(CRITICALITY)}")
    return assets


def _conditions(value: str | None, where: str) -> str:
    key = re.sub(r"[\s_]+", "-", (value or "").strip().lower())
    if key not in CONDITIONS:
        raise ValueError(f"{where}: conditions must be empty, 'met' or 'not-met', not {value!r}")
    return key


def load_findings(path: str | Path) -> list[tuple[str, str, str]]:
    """A scanner export as CSV with 'asset' and 'cve' columns, and an optional 'conditions' column:
    empty (not checked yet), 'met' or 'not-met'."""
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return [(row["asset"].strip(), row["cve"].strip().upper(),
                 _conditions(row.get("conditions"), f"{path} line {n}"))
                for n, row in enumerate(csv.DictReader(fh), start=2)]


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).strip()


def _contains(haystack: str, needle: str) -> bool:
    return bool(needle) and re.search(rf"(^| ){re.escape(needle)}( |$)", haystack) is not None


def product_matches(asset: dict, kev_entry: dict) -> bool:
    """Whole-word match on vendor and product (or any alias). Deliberately strict: no fuzzy matching."""
    vendor, kev_vendor = _norm(asset.get("vendor")), _norm(kev_entry.get("vendorProject"))
    if vendor and not (_contains(kev_vendor, vendor) or _contains(vendor, kev_vendor)):
        return False
    kev_product = _norm(kev_entry.get("product"))
    names = [_norm(asset.get("product"))] + [_norm(a) for a in asset.get("aliases", [])]
    return any(_contains(kev_product, n) or _contains(n, kev_product) for n in names if n)


def kev_matches(inventory: list[dict], kev: dict, since_days: int, today: date) -> list[tuple[dict, str]]:
    cutoff = (today - timedelta(days=since_days)).isoformat()
    pairs = []
    for cve, entry in kev.items():
        if cve.startswith("_") or entry.get("dateAdded", "") < cutoff:
            continue
        pairs += [(asset, cve) for asset in inventory if product_matches(asset, entry)]
    return pairs


def pct(x: float) -> str:
    """Whole percent, except near the top where rounding would turn 99.7% into a false 100%."""
    return f"{x:.1%}" if 0.995 <= x < 1 else f"{x:.0%}"


def decide(f: Finding) -> tuple[str, list[str]]:
    reasons = []
    active = f.in_kev or f.exploitation == "active"
    internet = f.exposure == "internet"
    important = CRITICALITY[f.criticality] >= CRITICALITY["high"]
    epss = f.epss or 0.0

    if f.in_kev:
        reasons.append(f"Exploited in the wild (CISA KEV, added {f.kev_added})")
    elif f.exploitation == "active":
        reasons.append("Exploited in the wild (CISA SSVC)")
    elif f.exploitation == "poc":
        reasons.append("Public proof-of-concept exists")
    if f.ransomware:
        reasons.append("Used in ransomware campaigns")
    if f.epss is not None and epss >= EPSS_ELEVATED:
        reasons.append(f"EPSS {pct(epss)} chance of exploitation in 30 days")
    if f.automatable == "yes":
        reasons.append("Exploitation can be automated")
    if f.technical_impact == "total":
        reasons.append("Gives full control of the system")
    reasons.append("Internet-facing" if internet else "Internal only")
    reasons.append(f"Asset criticality: {f.criticality}")
    if f.cvss is not None:
        reasons.append(f"CVSS {f.cvss}")

    if active and (internet or important or f.ransomware):
        tier = "Act"
    elif active or (epss >= EPSS_HIGH and internet) or (
            f.exploitation == "poc" and f.automatable == "yes" and internet and important):
        tier = "Attend"
    elif epss >= EPSS_ELEVATED or f.exploitation == "poc" or ((f.cvss or 0) >= 9.0 and internet):
        tier = "Track*"
    else:
        tier = "Track"
    return tier, reasons


def _shorten(text: str, limit: int = 90) -> str:
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "..."


def _order(f: Finding):
    return (TIERS.index(f.tier), -CRITICALITY[f.criticality], f.exposure != "internet",
            -(f.epss or 0.0), -(f.cvss or 0.0), f.asset, f.cve)


def prioritize(inventory, sources, findings=None, since_days=30, today=None, sla_days=None) -> list[Finding]:
    today = today or date.today()
    sla = {**DEFAULT_SLA_DAYS, **(sla_days or {})}
    by_name = {a["name"]: a for a in inventory}
    kev = sources.kev()

    pairs = []
    for row in findings or []:      # (asset, cve) or (asset, cve, conditions)
        name, cve = row[0], row[1]
        if name in by_name:
            conditions = _conditions(row[2] if len(row) > 2 else "", f"finding {name} {cve}")
            pairs.append((by_name[name], cve, "scanner", CONDITIONS[conditions]))
    confirmed = {(a["name"], cve) for a, cve, _, _ in pairs}
    pairs += [(a, cve, "kev-match", "product") for a, cve in kev_matches(inventory, kev, since_days, today)
              if (a["name"], cve) not in confirmed]

    cves = sorted({cve for _, cve, _, _ in pairs})
    epss = sources.epss(cves) if cves else {}
    records = {cve: sources.cve(cve) for cve in cves}

    results = []
    for asset, cve, origin, match in pairs:
        entry, record, score = kev.get(cve), records[cve], epss.get(cve, {})
        f = Finding(asset=asset["name"], cve=cve, origin=origin, match=match,
                    product=f"{asset.get('vendor', '')} {asset.get('product', '')}".strip(),
                    exposure=asset["exposure"], criticality=asset["criticality"], owner=asset.get("owner", ""),
                    name=(entry or {}).get("vulnerabilityName") or _shorten(record["description"]),
                    in_kev=entry is not None, kev_added=(entry or {}).get("dateAdded"),
                    kev_due=(entry or {}).get("dueDate"),
                    ransomware=(entry or {}).get("knownRansomwareCampaignUse") == "Known",
                    epss=score.get("epss"), epss_percentile=score.get("percentile"), cvss=record["cvss"],
                    exploitation=record["exploitation"], automatable=record["automatable"],
                    technical_impact=record["technical_impact"])
        f.tier, f.reasons = decide(f)
        f.due = (today + timedelta(days=sla[f.tier])).isoformat()
        results.append(f)
    return sorted(results, key=_order)
