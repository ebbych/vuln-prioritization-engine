# vulnrank

Tells you which vulnerabilities to fix first, every day, and why. It combines public exploit data with your own asset inventory and writes a short ranked brief.

> Status: v0.2. The engine, brief, dashboard and tests work, and it has been run against live CISA and EPSS data. The scheduled GitHub workflow has not been run yet (details under "What is and is not verified").

## What it does

1. Reads your asset inventory (YAML) and, if you have one, a scanner export (CSV of asset and CVE).
2. Pulls three public sources:
   - **CISA KEV**: vulnerabilities known to be exploited in the wild.
   - **FIRST EPSS**: the probability a vulnerability will be exploited in the next 30 days.
   - **CVE records** with CISA's SSVC enrichment: whether exploitation is active, whether it can be automated, and how much control it gives.
3. Matches new KEV entries to the products you run, even without a scanner finding.
4. Puts every finding in one of four tiers with a due date and the reasons behind it.
5. Reports what changed since the last run.

![How it works](docs/overview.svg)

Read the [whitepaper](docs/WHITEPAPER.md) for the reasoning and a real run.

No AI model is involved in the decision. The rules are a short table you can read, test and defend to an auditor.

## The rules

| Tier | Meaning | Default deadline | When |
|---|---|---|---|
| **Act** | Fix or mitigate now | 2 days | Exploited in the wild **and** the asset is internet-facing, high or critical, or the flaw is used by ransomware |
| **Attend** | Fix this week | 7 days | Exploited in the wild on a lower-risk asset; or EPSS at least 50% on an internet-facing asset; or an automatable public exploit on an important internet-facing asset |
| **Track\*** | Fix this month | 30 days | EPSS at least 10%, a public proof-of-concept, or CVSS 9+ on an internet-facing asset |
| **Track** | Normal patch cycle | 90 days | Everything else |

The tier names follow SSVC. The rule table is a simplified one of my own and is not CISA's official decision tree. Thresholds and deadlines live in `vulnrank/engine.py`.

CVSS is deliberately a minor input. In the sample run, the CVE record for Zerologon (CVE-2020-1472) carries a CVSS of 5.5, yet it lands in Act because it is in KEV, used by ransomware, and sits on a domain controller.

## Run it

```bash
pip install -e ".[dev]"
pytest                                    # 20 tests, no network needed
vulnrank run --inventory examples/inventory.yaml --findings examples/findings.csv \
  --state state.json --out brief.md --html dashboard.html
```

Open `dashboard.html` in a browser. It is one file with no server and no internet needed: tier counts you can click to filter, search, filters by owner and exposure, sortable columns, and the reasons behind each tier when you click a row. See [examples/sample-dashboard.html](examples/sample-dashboard.html).

See [examples/sample-brief.md](examples/sample-brief.md) for real output.

Options: `--since-days N` sets how far back to match new KEV entries (default 30). `--json out.json` writes machine-readable results. `--fail-on-act` exits with status 2 when anything is in Act, for use in pipelines.

### Inventory format

```yaml
assets:
  - name: fw-edge-01
    vendor: Palo Alto Networks
    product: PAN-OS
    aliases: []            # other names the product goes by in KEV
    exposure: internet     # internet | internal
    criticality: critical  # low | medium | high | critical
    owner: network-team
```

### Run it daily

`.github/workflows/daily-brief.yml` runs every day, writes `briefs/YYYY-MM-DD.md` and commits it. Point it at your own inventory first.

## What is and is not verified

| Piece | State |
|---|---|
| Decision rules, ranking, change tracking, brief | Tested (20 tests) |
| CISA KEV fetch | Run live via CISA's GitHub mirror. The primary cisa.gov URL was blocked from my build environment, so the fallback path is the one proven. |
| CVE record + SSVC parsing | Run live against real records |
| EPSS fetch | Run live from a Windows machine on 2026-11-14: scores returned and used in the ranking. It was blocked from the build environment, so the sample files in `examples/` show the "data gap" notice. |
| GitHub workflow | Written, not run |

## Known limits

- **Product matches are not version checks.** A KEV entry matched by product name is marked "product match only; check version". Only scanner findings count as confirmed.
- **Matching is strict whole-word matching** on vendor and product. Add `aliases` when KEV uses a different product name. Broad products such as "Windows" will match many entries.
- **Exposure and criticality are whatever you put in the inventory.** The ranking is only as good as that file.

## Roadmap

1. Version-range checks against the CVE record's affected versions.
2. Import from scanners (Tenable, Qualys, Rapid7, Wiz) and from a CMDB.
3. Vendor advisory lookup, with an AI model summarising the fix and any workaround per finding.
4. Delivery to Slack, email or a ticketing system.
5. Hook into the security agent as an MCP server so it can answer "what should we patch today?".

## License

MIT. See [LICENSE](LICENSE).
