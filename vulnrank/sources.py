"""Public vulnerability data: CISA KEV, FIRST EPSS, and CVE records with CISA's SSVC enrichment.

Every source is optional at run time. If one cannot be reached, the engine carries on with the
others and the brief says which data was missing.
"""
import json
import urllib.request
from datetime import date
from pathlib import Path

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",  # CISA's mirror
]
EPSS_URL = "https://api.first.org/data/v1/epss?cve={cves}"
CVE_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{cve}.json"


def http_get(url: str, timeout: int = 30) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "vulnrank/0.1"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def cve_url(cve: str) -> str:
    _, year, number = cve.upper().split("-")
    bucket = (number[:-3] or "0") + "xxx"
    return CVE_URL.format(year=year, bucket=bucket, cve=cve.upper())


def parse_cve_record(record: dict) -> dict:
    """Pull out the CVSS base score and CISA's SSVC decision points from a CVE JSON 5 record."""
    out = {"cvss": None, "cvss_version": None, "exploitation": None, "automatable": None,
           "technical_impact": None, "description": ""}
    containers = record.get("containers", {})
    cna = containers.get("cna", {})
    for d in cna.get("descriptions", []):
        if d.get("lang", "").startswith("en"):
            out["description"] = d.get("value", "")
            break
    best = None
    for container in [cna] + containers.get("adp", []):
        for metric in container.get("metrics") or []:
            for key, version in (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0")):
                if key in metric and best is None and metric[key].get("baseScore") is not None:
                    best = (float(metric[key]["baseScore"]), version)
            other = metric.get("other") or {}
            if other.get("type") == "ssvc":
                for option in other.get("content", {}).get("options", []):
                    for name, value in option.items():
                        out[name.lower().replace(" ", "_")] = str(value).lower()
    if best:
        out["cvss"], out["cvss_version"] = best
    return out


class Sources:
    def __init__(self, cache_dir: str | Path = ".vulnrank_cache", fetch=http_get):
        self.dir = Path(cache_dir) / date.today().isoformat()
        self.fetch = fetch
        self.problems: list[str] = []

    def _cached(self, name: str, loader):
        path = self.dir / name
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        data = loader()
        self.dir.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
        return data

    def kev(self) -> dict:
        """{cve: entry} for the whole catalog, plus the catalog version under the key '_version'."""
        def load():
            errors = []
            for url in KEV_URLS:
                try:
                    return json.loads(self.fetch(url))
                except Exception as exc:
                    errors.append(f"{url}: {exc}")
            raise RuntimeError("; ".join(errors))
        try:
            catalog = self._cached("kev.json", load)
        except Exception as exc:
            self.problems.append(f"CISA KEV unavailable ({exc})")
            return {}
        entries = {v["cveID"]: v for v in catalog.get("vulnerabilities", [])}
        entries["_version"] = catalog.get("catalogVersion")
        return entries

    def epss(self, cves: list[str]) -> dict:
        """{cve: {"epss": probability, "percentile": rank}}. Empty if FIRST cannot be reached."""
        scores = {}
        cves = sorted(set(cves))
        try:
            for i in range(0, len(cves), 80):
                batch = cves[i:i + 80]
                data = self._cached(f"epss_{batch[0]}_{len(batch)}.json",
                                    lambda: json.loads(self.fetch(EPSS_URL.format(cves=",".join(batch)))))
                for row in data.get("data", []):
                    scores[row["cve"]] = {"epss": float(row["epss"]), "percentile": float(row["percentile"])}
        except Exception as exc:
            self.problems.append(f"EPSS unavailable ({exc})")
        return scores

    def cve(self, cve: str) -> dict:
        try:
            return parse_cve_record(self._cached(f"{cve}.json", lambda: json.loads(self.fetch(cve_url(cve)))))
        except Exception as exc:
            self.problems.append(f"CVE record for {cve} unavailable ({exc})")
            return parse_cve_record({})
