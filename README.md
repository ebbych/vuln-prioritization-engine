# vulnrank

Tells you which vulnerabilities to fix first, every day, and why. It combines public exploit data with your own asset inventory and writes a short ranked brief.

> Status: v0.3. The engine, brief, dashboard, MCP server and tests work. It has been run against live CISA and EPSS data, and the scheduled GitHub workflow has published a brief every day since mid-November 2026 (see `briefs/`).

## What it does

1. Reads your asset inventory (YAML) and, if you have one, a scanner export (CSV of asset and CVE, with an optional column saying whether you checked the exploit's conditions).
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
pytest                                    # 27 tests, no network needed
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

### Findings format

```csv
asset,cve,conditions
fw-edge-01,CVE-2024-3400,met
dc-01,CVE-2020-1472,
```

`conditions` is optional. Leave it empty until someone has checked whether the conditions the exploit needs hold on that asset (a feature turned on, a setting, a reachable service), then set it to `met` or `not-met`.

### Match states

Every finding says how far it has been confirmed on the asset:

| Match | Meaning |
|---|---|
| Product match only; check version | A new KEV entry names a product you run. Nobody has checked the version. |
| Version confirmed (scanner); exploit conditions not checked | A scanner reports the CVE on that asset. KEV, EPSS and SSVC describe the CVE in the world, so it may still not be exploitable on this host. |
| Version confirmed; exploit conditions checked and met | Someone checked, and the asset is exploitable. |
| Version confirmed; exploit conditions checked and not met | Someone checked, and the conditions do not hold on that asset. |

The match state is a label. It does not change the tier: a finding whose conditions are not met keeps its tier so that the decision to deprioritise it stays with a person.

## Use it from an AI agent (MCP)

vulnrank runs as a read-only [Model Context Protocol](https://modelcontextprotocol.io) server, so an AI agent can ask what to patch first, or how exposed the host in an alert is:

```bash
python -m vulnrank.mcp_server --inventory examples/inventory.yaml --findings examples/findings.csv
```

| Tool | Answers |
|---|---|
| `vulnrank_summary` | How many findings sit in each tier, and any data gaps in this run |
| `vulnrank_top` | The most urgent findings, with tier, due date, owner and reasons |
| `vulnrank_asset` | Every finding on one host, with its exposure and criticality |
| `vulnrank_cve` | Which hosts a CVE affects here, and how urgent it is on each |

Every answer carries a source label and the finding's match state, so product-name matches show as unconfirmed. The server takes no actions and needs no extra dependencies. It has been checked against the official MCP Python SDK client (2.3.0).

### Run it daily

`.github/workflows/daily-brief.yml` runs every day, writes `briefs/YYYY-MM-DD.md` and commits it. Point it at your own inventory first.

## What is and is not verified

| Piece | State |
|---|---|
| Decision rules, ranking, match states, change tracking, brief, dashboard, MCP server | Tested |
| CISA KEV fetch | Run live via CISA's GitHub mirror. The primary cisa.gov URL was blocked from my build environment, so the fallback path is the one proven. |
| CVE record + SSVC parsing | Run live against real records |
| EPSS fetch | Run live from a Windows machine on 2026-11-14: scores returned and used in the ranking. It was blocked from the build environment, so the sample files in `examples/` show the "data gap" notice. |
| GitHub workflow | Running daily since November 2026; each run commits a brief to `briefs/` |
| MCP server | Checked against the official MCP Python SDK client: handshake, tool list, calls and error handling |

## Known limits

- **Product matches are not version checks.** A KEV entry matched by product name is marked "product match only; check version". Only scanner findings count as confirmed.
- **A confirmed version is not a confirmed exploit.** vulnrank does not check exploit conditions itself. It shows "exploit conditions not checked" until you record the result in the findings file.
- **Matching is strict whole-word matching** on vendor and product. Add `aliases` when KEV uses a different product name. Broad products such as "Windows" will match many entries.
- **Exposure and criticality are whatever you put in the inventory.** The ranking is only as good as that file.

## Roadmap

1. Version-range checks against the CVE record's affected versions.
2. Import from scanners (Tenable, Qualys, Rapid7, Wiz) and from a CMDB.
3. Vendor advisory lookup, with an AI model summarising the fix and any workaround per finding.
4. Delivery to Slack, email or a ticketing system.
5. ~~Run as an MCP server~~ Done in v0.3. Next: used by the vuln agent in Bastion Security Agents, which is in development.

## License

MIT. See [LICENSE](LICENSE).
