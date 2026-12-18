# Vulnerability brief, 2026-12-18

**Act**: 9 | **Attend**: 0 | **Track***: 1 | **Track**: 0

CISA KEV catalog version 2026.12.17.

## Act: fix or mitigate now

| Asset | CVE | Vulnerability | Why | Fix by | Owner | Confirmed? |
|---|---|---|---|---|---|---|
| fw-edge-01 | CVE-2024-3400 | Palo Alto Networks PAN-OS Command Injection Vulnerability | Exploited in the wild (CISA KEV, added 2024-04-12); Used in ransomware campaigns; EPSS 100.0% chance of exploitation in 30 days; Exploitation can be automated; Gives full control of the system; Internet-facing; Asset criticality: critical; CVSS 10.0 | 2026-12-20 | network-team | Yes (scanner) |
| fw-edge-01 | CVE-2026-0342 | Palo Alto PAN-OS Improper Verification of Cryptographic Signature Vulnerability | Exploited in the wild (CISA KEV, added 2026-12-10); Internet-facing; Asset criticality: critical; CVSS 8.3 | 2026-12-20 | network-team | No, product match only; check version |
| dc-01 | CVE-2020-1472 | Microsoft Netlogon Privilege Escalation Vulnerability | Exploited in the wild (CISA KEV, added 2021-11-03); Used in ransomware campaigns; EPSS 99% chance of exploitation in 30 days; Exploitation can be automated; Gives full control of the system; Internal only; Asset criticality: critical; CVSS 5.5 | 2026-12-20 | identity-team | Yes (scanner) |
| dc-01 | CVE-2026-105519 | Microsoft Windows Improper Resolution of Path Equivalence Vulnerability | Exploited in the wild (CISA KEV, added 2026-12-10); EPSS 99% chance of exploitation in 30 days; Gives full control of the system; Internal only; Asset criticality: critical; CVSS 8.1 | 2026-12-20 | identity-team | No, product match only; check version |
| dc-01 | CVE-2026-145705 | Microsoft Windows Out-of-bounds Read Vulnerability | Exploited in the wild (CISA KEV, added 2026-12-16); EPSS 79% chance of exploitation in 30 days; Exploitation can be automated; Internal only; Asset criticality: critical; CVSS 7.5 | 2026-12-20 | identity-team | No, product match only; check version |
| mail-01 | CVE-2021-26855 | Microsoft Exchange Server Remote Code Execution Vulnerability | Exploited in the wild (CISA KEV, added 2021-11-03); Used in ransomware campaigns; EPSS 100.0% chance of exploitation in 30 days; Exploitation can be automated; Gives full control of the system; Internet-facing; Asset criticality: high; CVSS 9.1 | 2026-12-20 | messaging-team | Yes (scanner) |
| mail-01 | CVE-2026-145693 | Microsoft Exchange Server Improper Neutralization of Input During Web Page Generation (Cross-site Scripting) Vulnerability | Exploited in the wild (CISA KEV, added 2026-12-07); EPSS 30% chance of exploitation in 30 days; Gives full control of the system; Internet-facing; Asset criticality: high; CVSS 9.3 | 2026-12-20 | messaging-team | No, product match only; check version |
| staff-browsers | CVE-2024-3157 | Google Chromium Out-of-Bounds Write Vulnerability | Exploited in the wild (CISA KEV, added 2026-12-16); Gives full control of the system; Internet-facing; Asset criticality: medium; CVSS 8.3 | 2026-12-20 | endpoint-team | No, product match only; check version |
| wiki-01 | CVE-2023-22515 | Atlassian Confluence Data Center and Server Broken Access Control Vulnerability | Exploited in the wild (CISA KEV, added 2023-10-05); Used in ransomware campaigns; EPSS 100.0% chance of exploitation in 30 days; Exploitation can be automated; Gives full control of the system; Internal only; Asset criticality: medium; CVSS 10.0 | 2026-12-20 | it-apps | Yes (scanner) |

## Track*: fix this month, watch closely

| Asset | CVE | Vulnerability | Why | Fix by | Owner | Confirmed? |
|---|---|---|---|---|---|---|
| esx-cluster | CVE-2021-21974 | OpenSLP as used in ESXi (7.0 before ESXi70U1c-17325551, 6.7 before ESXi670-202102401-SG,... | Public proof-of-concept exists; EPSS 45% chance of exploitation in 30 days; Gives full control of the system; Internal only; Asset criticality: critical; CVSS 8.8 | 2027-01-17 | infra-team | Yes (scanner) |

---
Rules: `Act` = exploited in the wild and the asset is internet-facing, high-criticality, or the flaw is used by ransomware. `Attend` = exploited elsewhere, or very likely to be (EPSS at least 50%) on an internet-facing asset. `Track*` = elevated likelihood, a public proof-of-concept, or CVSS 9+ on an internet-facing asset. `Track` = everything else.
