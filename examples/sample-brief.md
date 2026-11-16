# Vulnerability brief, 2026-11-13

**Act**: 10 | **Attend**: 0 | **Track***: 1 | **Track**: 0

CISA KEV catalog version 2026.11.10.

> **Data gaps in this run.** Decisions below were made without the missing data:
> - EPSS unavailable (<urlopen error Tunnel connection failed: 403 Forbidden>)

## Act: fix or mitigate now

| Asset | CVE | Vulnerability | Why | Fix by | Owner | Confirmed? |
|---|---|---|---|---|---|---|
| fw-edge-01 | CVE-2024-3400 | Palo Alto Networks PAN-OS Command Injection Vulnerability | Exploited in the wild (CISA KEV, added 2024-04-12); Used in ransomware campaigns; Exploitation can be automated; Gives full control of the system; Internet-facing; Asset criticality: critical; CVSS 10.0 | 2026-11-15 | network-team | Yes (scanner) |
| fw-edge-01 | CVE-2026-0322 | Palo Alto Networks PAN-OS Code Injection Vulnerability | Exploited in the wild (CISA KEV, added 2026-10-14); Gives full control of the system; Internet-facing; Asset criticality: critical; CVSS 8.6 | 2026-11-15 | network-team | No, product match only; check version |
| dc-01 | CVE-2026-96951 | Microsoft Windows Command Injection Vulnerability | Exploited in the wild (CISA KEV, added 2026-10-13); Gives full control of the system; Internal only; Asset criticality: critical; CVSS 8.8 | 2026-11-15 | identity-team | No, product match only; check version |
| dc-01 | CVE-2020-1472 | Microsoft Netlogon Privilege Escalation Vulnerability | Exploited in the wild (CISA KEV, added 2021-11-03); Used in ransomware campaigns; Exploitation can be automated; Gives full control of the system; Internal only; Asset criticality: critical; CVSS 5.5 | 2026-11-15 | identity-team | Yes (scanner) |
| mail-01 | CVE-2021-26855 | Microsoft Exchange Server Remote Code Execution Vulnerability | Exploited in the wild (CISA KEV, added 2021-11-03); Used in ransomware campaigns; Exploitation can be automated; Gives full control of the system; Internet-facing; Asset criticality: high; CVSS 9.1 | 2026-11-15 | messaging-team | Yes (scanner) |
| vpn-01 | CVE-2026-104935 | Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability | Exploited in the wild (CISA KEV, added 2026-10-13); Exploitation can be automated; Gives full control of the system; Internet-facing; Asset criticality: high; CVSS 8.6 | 2026-11-15 | network-team | No, product match only; check version |
| vpn-01 | CVE-2026-111357 | Ivanti Connect Secure Missing Authentication for Critical Function Vulnerability | Exploited in the wild (CISA KEV, added 2026-10-30); Gives full control of the system; Internet-facing; Asset criticality: high; CVSS 7.0 | 2026-11-15 | network-team | No, product match only; check version |
| vpn-01 | CVE-2026-118527 | Ivanti Connect Secure Generation of Predictable Numbers or Identifiers Vulnerability | Exploited in the wild (CISA KEV, added 2026-10-30); Internet-facing; Asset criticality: high; CVSS 4.3 | 2026-11-15 | network-team | No, product match only; check version |
| staff-browsers | CVE-2026-125350 | Google Chromium Use-After-Free Vulnerability | Exploited in the wild (CISA KEV, added 2026-11-10); Gives full control of the system; Internet-facing; Asset criticality: medium; CVSS 8.8 | 2026-11-15 | endpoint-team | No, product match only; check version |
| wiki-01 | CVE-2023-22515 | Atlassian Confluence Data Center and Server Broken Access Control Vulnerability | Exploited in the wild (CISA KEV, added 2023-10-05); Used in ransomware campaigns; Exploitation can be automated; Gives full control of the system; Internal only; Asset criticality: medium; CVSS 10.0 | 2026-11-15 | it-apps | Yes (scanner) |

## Track*: fix this month, watch closely

| Asset | CVE | Vulnerability | Why | Fix by | Owner | Confirmed? |
|---|---|---|---|---|---|---|
| esx-cluster | CVE-2021-21974 | OpenSLP as used in ESXi (7.0 before ESXi70U1c-17325551, 6.7 before ESXi670-202102401-SG,... | Public proof-of-concept exists; Gives full control of the system; Internal only; Asset criticality: critical; CVSS 8.8 | 2026-12-13 | infra-team | Yes (scanner) |

---
Rules: `Act` = exploited in the wild and the asset is internet-facing, high-criticality, or the flaw is used by ransomware. `Attend` = exploited elsewhere, or very likely to be (EPSS at least 50%) on an internet-facing asset. `Track*` = elevated likelihood, a public proof-of-concept, or CVSS 9+ on an internet-facing asset. `Track` = everything else.
