# Vulnerability brief, 2026-12-26

**Act**: 9 | **Attend**: 0 | **Track***: 1 | **Track**: 0

CISA KEV catalog version 2026.12.23.

## Act: fix or mitigate now

| Asset | CVE | Vulnerability | Why | Fix by | Owner | Match |
|---|---|---|---|---|---|---|
| fw-edge-01 | CVE-2024-3400 | Palo Alto Networks PAN-OS Command Injection Vulnerability | Exploited in the wild (CISA KEV, added 2024-04-12); Used in ransomware campaigns; EPSS 100.0% chance of exploitation in 30 days; Exploitation can be automated; Gives full control of the system; Internet-facing; Asset criticality: critical; CVSS 10.0 | 2026-12-28 | network-team | Version confirmed; exploit conditions checked and met |
| fw-edge-01 | CVE-2026-0342 | Palo Alto PAN-OS Improper Verification of Cryptographic Signature Vulnerability | Exploited in the wild (CISA KEV, added 2026-12-10); Internet-facing; Asset criticality: critical; CVSS 8.3 | 2026-12-28 | network-team | Product match only; check version |
| dc-01 | CVE-2026-105519 | Microsoft Windows Improper Resolution of Path Equivalence Vulnerability | Exploited in the wild (CISA KEV, added 2026-12-10); EPSS 99.9% chance of exploitation in 30 days; Gives full control of the system; Internal only; Asset criticality: critical; CVSS 8.1 | 2026-12-28 | identity-team | Product match only; check version |
| dc-01 | CVE-2020-1472 | Microsoft Netlogon Privilege Escalation Vulnerability | Exploited in the wild (CISA KEV, added 2021-11-03); Used in ransomware campaigns; EPSS 99% chance of exploitation in 30 days; Exploitation can be automated; Gives full control of the system; Internal only; Asset criticality: critical; CVSS 5.5 | 2026-12-28 | identity-team | Version confirmed (scanner); exploit conditions not checked |
| dc-01 | CVE-2026-145705 | Microsoft Windows Out-of-bounds Read Vulnerability | Exploited in the wild (CISA KEV, added 2026-12-16); EPSS 81% chance of exploitation in 30 days; Exploitation can be automated; Internal only; Asset criticality: critical; CVSS 7.5 | 2026-12-28 | identity-team | Product match only; check version |
| mail-01 | CVE-2021-26855 | Microsoft Exchange Server Remote Code Execution Vulnerability | Exploited in the wild (CISA KEV, added 2021-11-03); Used in ransomware campaigns; EPSS 100.0% chance of exploitation in 30 days; Exploitation can be automated; Gives full control of the system; Internet-facing; Asset criticality: high; CVSS 9.1 | 2026-12-28 | messaging-team | Version confirmed (scanner); exploit conditions not checked |
| mail-01 | CVE-2026-145693 | Microsoft Exchange Server Improper Neutralization of Input During Web Page Generation (Cross-site Scripting) Vulnerability | Exploited in the wild (CISA KEV, added 2026-12-07); EPSS 37% chance of exploitation in 30 days; Gives full control of the system; Internet-facing; Asset criticality: high; CVSS 9.3 | 2026-12-28 | messaging-team | Product match only; check version |
| staff-browsers | CVE-2024-3157 | Google Chromium Out-of-Bounds Write Vulnerability | Exploited in the wild (CISA KEV, added 2026-12-16); Gives full control of the system; Internet-facing; Asset criticality: medium; CVSS 8.3 | 2026-12-28 | endpoint-team | Product match only; check version |
| wiki-01 | CVE-2023-22515 | Atlassian Confluence Data Center and Server Broken Access Control Vulnerability | Exploited in the wild (CISA KEV, added 2023-10-05); Used in ransomware campaigns; EPSS 100.0% chance of exploitation in 30 days; Exploitation can be automated; Gives full control of the system; Internal only; Asset criticality: medium; CVSS 10.0 | 2026-12-28 | it-apps | Version confirmed (scanner); exploit conditions not checked |

## Track*: fix this month, watch closely

| Asset | CVE | Vulnerability | Why | Fix by | Owner | Match |
|---|---|---|---|---|---|---|
| esx-cluster | CVE-2021-21974 | OpenSLP as used in ESXi (7.0 before ESXi70U1c-17325551, 6.7 before ESXi670-202102401-SG,... | Public proof-of-concept exists; EPSS 38% chance of exploitation in 30 days; Gives full control of the system; Internal only; Asset criticality: critical; CVSS 8.8 | 2027-01-25 | infra-team | Version confirmed (scanner); exploit conditions not checked |

---
Rules: `Act` = exploited in the wild and the asset is internet-facing, high-criticality, or the flaw is used by ransomware. `Attend` = exploited elsewhere, or very likely to be (EPSS at least 50%) on an internet-facing asset. `Track*` = elevated likelihood, a public proof-of-concept, or CVSS 9+ on an internet-facing asset. `Track` = everything else.
Match: a product match is not a version check, and a confirmed version still says nothing about whether the conditions the exploit needs hold on that asset. Record what you checked in the findings file's `conditions` column (met or not-met).
