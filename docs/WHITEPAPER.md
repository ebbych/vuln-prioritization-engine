# Fix what attackers use

**A small, rule-based engine that tells a security team which vulnerabilities to fix first, and why.**

Ebenezer Chunduru · November 2026 · v0.2

![How it works](overview.svg)

## Summary

Most teams still sort vulnerability findings by CVSS score. CVSS measures how bad a flaw could be. It does not say whether anyone is exploiting it, or whether the affected machine matters. This project ranks findings by three other questions:

1. Is it being exploited right now?
2. How likely is exploitation in the next 30 days?
3. Where does it sit in our environment?

It answers them with public data and a short rule table, and it produces a daily brief and a one-page dashboard. No AI model makes the decision, so every ranking can be explained and audited.

In a live run on 14 November 2026 against a small example environment, the engine put Zerologon (CVE-2020-1472) in the top tier even though its CVE record carries a CVSS score of 5.5. It also flagged three vulnerabilities that no scanner had reported yet, because CISA had added them to its exploited list in the previous two weeks and the inventory listed the affected products.

## The problem

A scanner export for a mid-sized company can hold thousands of findings, and a large share are rated high or critical. A patch team cannot fix them all at once, so the order matters. Sorting by CVSS has two weaknesses:

- **It ignores exploitation.** A 9.8 that nobody has ever exploited sits above a 5.5 that ransomware groups use every week.
- **It ignores context.** The same flaw on an internet-facing firewall and on an isolated test machine gets the same score.

The data to do better is public and free. The work is in combining it with what a team knows about its own assets.

## How it works

### Inputs from the team

- **Asset inventory** (a YAML file): each asset's vendor, product, whether it is internet-facing or internal, how critical it is, and who owns it.
- **Scanner findings** (a CSV of asset and CVE). Optional.

### Public sources

| Source | What it adds |
|---|---|
| CISA Known Exploited Vulnerabilities (KEV) | Whether the flaw is exploited in the wild, when it was added, and whether ransomware uses it |
| FIRST EPSS | The probability of exploitation in the next 30 days |
| CVE records with CISA's SSVC data | Whether a public exploit exists, whether exploitation can be automated, and how much control it gives |

### The rules

Each finding lands in one of four tiers. The tier names follow SSVC. The rule table is a simplified one written for this project and is not CISA's official decision tree.

| Tier | Meaning | Deadline | When |
|---|---|---|---|
| **Act** | Fix or mitigate now | 2 days | Exploited in the wild, and the asset is internet-facing, high or critical, or the flaw is used by ransomware |
| **Attend** | Fix this week | 7 days | Exploited in the wild on a lower-risk asset; or EPSS at least 50% on an internet-facing asset; or an automatable public exploit on an important internet-facing asset |
| **Track\*** | Fix this month | 30 days | EPSS at least 10%, a public proof-of-concept, or CVSS 9+ on an internet-facing asset |
| **Track** | Normal patch cycle | 90 days | Everything else |

CVSS is deliberately a minor input.

### Catching new threats before the scanner does

When CISA adds a vulnerability to KEV, the engine compares the affected vendor and product with the inventory. A match is reported straight away, marked "product match only; check version", so the team can confirm it before the next scan runs.

### Outputs

- **A brief** in Markdown: findings by tier, the reasons for each, a due date and an owner.
- **A dashboard**: one HTML file, no server needed. Tier counts, filters, search, sortable columns, and the reasons behind each tier.
- **What changed**: new findings, tier changes and resolved items since the previous run.
- **JSON** for other tools, and an exit code a pipeline can act on.

## A real run

Run on 14 November 2026 from a Windows laptop, using the example inventory (7 assets) and example scanner file in this repository, against live KEV, EPSS and CVE data.

**Result: 8 findings. 7 in Act, 1 in Track\*.**

| Asset | Vulnerability | CVSS | Tier | Main reasons |
|---|---|---|---|---|
| fw-edge-01 | CVE-2024-3400, PAN-OS command injection | 10.0 | Act | In KEV, ransomware use, internet-facing, critical asset |
| dc-01 | CVE-2020-1472, Zerologon | 5.5 | Act | In KEV, ransomware use, EPSS 99%, critical asset |
| mail-01 | CVE-2021-26855, Exchange remote code execution | 9.1 | Act | In KEV, ransomware use, internet-facing |
| wiki-01 | CVE-2023-22515, Confluence access control | 10.0 | Act | In KEV, ransomware use, EPSS 99% |
| vpn-01 | Two Ivanti Connect Secure flaws added to KEV on 30 October | 7.0, 4.3 | Act | In KEV, internet-facing. Product match only |
| staff-browsers | A Chromium flaw added to KEV on 10 November | 8.8 | Act | In KEV, internet-facing. Product match only |
| esx-cluster | CVE-2021-21974, ESXi OpenSLP | 8.8 | Track\* | Public proof-of-concept, EPSS 45%, internal only |

Two things stand out:

- **Zerologon, CVSS 5.5, is in the top tier.** A CVSS-sorted list would place it second from the bottom of this table.
- **The ESXi flaw, CVSS 8.8, is not.** It is not in KEV and the asset is internal, so it gets 30 days, not 2.

This is one small example environment. It shows the rules behaving as designed. It is not evidence about how the ranking performs across real organizations.

## What is and is not verified

| Piece | State |
|---|---|
| Decision rules, ranking, change tracking, brief, dashboard | Covered by 20 automated tests |
| KEV, EPSS and CVE record fetches | Run live on 14 November 2026 |
| Dashboard filtering, sorting and row details | Checked in a headless browser |
| Scheduled GitHub workflow | Written, not yet run |
| Accuracy of the ranking against real incidents | Not measured |

## Limits

- **Product matches are not version checks.** Only scanner findings count as confirmed.
- **The ranking depends on the inventory.** If an internet-facing server is listed as internal, the engine will under-rank its flaws.
- **The thresholds are judgment calls.** The EPSS cut-offs (10% and 50%) and the deadlines are reasonable defaults, not measured optima. They are set in one file and are easy to change.
- **No scanner integrations yet.** The team exports a CSV.

## What comes next

1. Version-range checks against the CVE record's affected versions.
2. Direct imports from common scanners.
3. Delivery of the daily brief to email, Slack or a ticketing system.
4. A plain-English interface through a security agent: "what should we patch today?"

## Sources

- CISA Known Exploited Vulnerabilities catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- FIRST Exploit Prediction Scoring System (EPSS): https://www.first.org/epss/
- CISA Stakeholder-Specific Vulnerability Categorization (SSVC): https://www.cisa.gov/ssvc
- CVE records: https://github.com/CVEProject/cvelistV5
