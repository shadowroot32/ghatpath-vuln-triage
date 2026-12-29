# Internship Report — Cyber Security

**Name:** Mustofa Habibi Bafadhal  
**Student ID / Roll Number:** *(Fill in your UNSIA NIM)*  
**Course:** Bachelor of Information Technology (S1 PJJ Teknologi Informasi)  
**College:** Universitas Siber Asia (UNSIA)  
**Internship Field:** Cyber Security  
**Internship ID:** `TOR-2612-K38DDB`  
**Platform:** Torodo by Workora (Online)  
**Start Date:** 28 December 2026  
**Valid Until / End Date:** 25 February 2027  

---

## 1. Introduction

This report documents my online Cyber Security internship conducted through Torodo by Workora under Intern ID `TOR-2612-K38DDB` (28 December 2026 to 25 February 2027). The programme started with platform onboarding and offer acceptance (Task 1), followed by three progressive technical projects set in a fictional intercity bus operator, **Ghatpath Coach Lines Pvt Ltd**. Although the company, employees, logs, and packages are synthetic and designed for offline training, every dataset mirrors real-world enterprise formats including HR rosters, DNS resolver logs, CycloneDX 1.5 SBOMs, OpenVEX statements, and OSV-style vulnerability feeds.

Each project was assigned through a structured written brief with strict acceptance criteria, automated format checkers, and public GitHub repository deliverables. Instead of relying on manual spreadsheets, I implemented reproducible Python scripts, unit tests, and CI workflows on my local machine, documenting both technical findings and executive recommendations.

---

## 2. Project 1: Quarterly User Access Review (Task 2)

**Objective & Business Impact:**  
Ghatpath Coach Lines needed a Q3 2026–27 User Access Review as of 30 November 2026 across four core systems: Active Directory (`directory`), `booking_console`, `finance`, and `vpn`. Unrevoked leaver accounts, expired contractors, and Segregation of Duties (SoD) conflicts expose an operator handling passenger bookings and supplier payouts to data theft and financial fraud.

**Methodology & Tools:**  
Using Python 3 (standard library only), I wrote modular scripts (`step1_people.py` to `step4_summary.py`) to normalise inconsistent HR dates (`YYYY-MM-DD` and `DD-MM-YYYY`), resolve a re-hired employee (`GCL-0060`), convert UTC VPN timestamps to IST (`UTC+05:30`), and map all 261 system accounts to 210 employees and 14 contractors in `identity_map.csv`. I then evaluated rules `AR-1` through `AR-8` and `SOD-1` through `SOD-4` to produce `findings.csv`, `ESCALATION.md`, and `ACCESS-REVIEW-REPORT.md`.

**Results:**  
The audit raised **57 findings** (3 Critical, 22 High, 12 Medium, 20 Low) and passed validation with **17 PASS, 0 FAIL**. Most urgently, I uncovered **3 Critical `POST_EXIT_ACTIVITY` findings** across two former employees: `GCL-0138` logged into `booking_console` two days post-exit, while `GCL-0181` (Aarti Deshpande) conducted two late-night post-exit VPN sessions from a new IP (`192.0.2.201`), transferring **~1.00 GB (`1,002,455,545` bytes)** outbound versus her ~2.33 MB pre-exit baseline. I also identified **6 SoD conflicts**, three of which were structurally built into `policy/role_matrix.csv`.

**What Went Wrong & Fix:**  
Initially, comparing raw UTC VPN timestamps against IST exit cutoffs risked missing a post-exit session that started at `19:05:33Z` on 14 November (`00:35:33 IST` on 15 November). Converting every timestamp to timezone-aware IST before applying the `23:59:59 IST` cutoff resolved this error.

**Repository Link:** `https://github.com/shadowroot32/ghatpath-access-review` *(update if your Task 2 repo name differs)*

---

## 3. Project 2: DNS Threat Hunt (Task 3)

**Objective & Business Impact:**  
Following two weak signals—a Belagavi counter PC (`BGM-CTR-02`) running slowly since Tuesday and an ISP notice that head office contacted a threat-listed domain on 19 November—I was tasked with hunting across one week of DNS logs (16–22 November 2026) without endpoint security telemetry, testing four hypotheses: Beaconing (H1), DGA (H2), DNS Tunnelling (H3), and Rare/Look-alike Domains (H4).

**Methodology & Tools:**  
I completed three helper functions in `starter/dnshunt.py` (`parse_depot_line`, `normalise_qname`, and `Leases.host_at` for DHCP lease attribution) until all 8 starter unit tests passed. Using custom Python scripts (`hunt_step1_explore.py` to `hunt_step4_generate.py`), I cleaned **120,605 DNS records** (removing 57 exact duplicates in depot logs, skipping 5 damaged lines, and noting one 25.7-minute HQ logging gap) and profiled normal traffic against `known_services.csv` and `change_log.csv`.

**Results:**  
All four hypotheses were confirmed across **three compromised hosts**, validated at **18 PASS, 0 FAIL** by `tools/check_hunt.py`:
- **`BGM-CTR-02` (H4 $\rightarrow$ H1):** Visited typosquatted `ghatpaht-refunds.example` and `quickfile-share.example` on 17 Nov, then beaconed 1,562 times to `cdn-mirror-sync.example` every ~297 seconds (CV `0.091`), persisting across a Friday reboot (`CHG-2026-121`).
- **`HQ-LT-ACC07` (H4 $\rightarrow$ H2):** Visited `invoice-viewer-pro.example` on 19 Nov, then generated 1,634 DGA `NXDOMAIN` queries over three days, resolving one C2 domain per day (`bzd4oepvbncride.example`, `vxecauqwrzert.example`, `ijskfrgluefp.example`).
- **`HQ-SRV-RPT01` (H3):** Sent 1,062 Base32-encoded `TXT` queries to `cloudsync-backup.example` on 21 Nov (`01:11–02:35 IST`), exfiltrating **`bookings_nov2026.csv`** (**72,590 bytes**, 1,200 rows of passenger bookings).

I also ruled out 5 benign look-alikes (kiosk heartbeats, CCTV NVR checks, printer `wpad.gcl.internal` NXDOMAINs, antivirus TXT lookups, and the new `sahyapay.example` partner) and wrote three daily detection rules in `detections.md` with zero false alarms.

**What Went Wrong & Fix:**  
Decoding the Base32 DNS tunnel initially failed with `binascii.Error: Incorrect padding` when decoding chunk-by-chunk. Inspecting the sequence boundaries revealed `seq 0` was the filename (`bookings_nov2026.csv`) and `seq 1038` was an `'end'` marker. Concatenating `seq 1..1037` before decoding cleanly recovered the full 72,590-byte dataset.

**Repository Link:** `https://github.com/shadowroot32/ghatpath-dns-hunt`

---

## 4. Project 3: SBOM Vulnerability Triage Tool (Task 4 — Capstone)

**Objective & Business Impact:**  
Ghatpath's security team previously triaged monthly SBOMs manually in spreadsheets, missing nested dependencies and leaving stale tickets open. I was asked to finish and verify an offline Python package (`vulntriage`) that ingests 6 CycloneDX 1.5 SBOMs, OPA/SEC advisory feeds, exploitation lists, OpenVEX statements, last-quarter tickets, and a release registry to produce an automated, CI-verified remediation plan for 1 December 2026.

**Methodology & Tools:**  
Using Python 3.10+ standard library only, I implemented `jsreg` (SemVer), `pyreg` (PEP 440), and `osdeb` (Debian dpkg) version comparators passing all 63 test vectors, built `feeds.py` (`load_sec`, graph-based `alias_groups`) and `pipeline.py`, wrote 20 new unit tests (`tests/test_policy_and_bugs.py`, bringing the suite to **36 passing tests**), and enabled GitHub Actions CI (`.github/workflows/ci.yml`).

**Results:**  
The pipeline audited **315 unique components** across 6 apps, loaded **189 advisory groups** (skipping 13 withdrawn), and generated **105 findings** (**103 actionable**: 7 P1, 30 P2, 49 P3, 17 P4; 2 `NOT_AFFECTED` via VEX; 1 invalid VEX statement; 7 overdue tickets; 4 tickets to close) and **93 package upgrades**, passing `tools/check_outputs.py` with **17 PASS, 0 FAIL**. I also found and fixed all **four planted starter bugs**: standard `round()` instead of CVSS 3.1 `Roundup` in `cvss.py`, unstripped `?qualifiers` and undecoded `%3A` in `purl.py`, lexicographical pre-release number comparison in `versions.py`, and missing recursive traversal of nested SBOM components in `sbom.py`.

**What Went Wrong & Fix:**  
After pushing to GitHub, the CI job failed on the final `"Committed outputs are up to date"` check even though all 36 tests passed locally. The cause was Windows CRLF (`\r\n`) line endings generated by Python's default `csv.DictWriter` clashing with Linux LF (`\n`) in GitHub Actions. Setting `lineterminator="\n"` and `newline="\n"` in `pipeline.py` resolved the mismatch and turned the CI pipeline green.

**Repository Link:** `https://github.com/shadowroot32/ghatpath-vuln-triage`

---

## 5. What I Learned

Before this internship, I had never written production-style security automation from raw specifications without external libraries. Three skills stood out:
1. **Timezone-safe forensic correlation:** Attributing dynamic DHCP leases and comparing UTC versus IST logs prevented missed post-exit VPN exfiltration in Task 2 and misattributed hosts in Task 3.
2. **Protocol-level decoding and noise filtering:** Reconstructing Base32 DNS tunnels while distinguishing legitimate `avshield.example` TXT traffic taught me how real threat hunting balances detection thresholds against false positives.
3. **Specification-driven security engineering:** Implementing CVSS 3.1 `Roundup`, Debian epoch/~ version ordering, OpenVEX validation, and GitHub Actions CI proved how subtle edge cases directly change risk priorities.

*Transparency Note:* I used Gemini AI as a collaborative learning partner to discuss debugging errors (such as Base32 padding and CI CRLF mismatches), double-check policy edge cases, and polish English documentation, while executing, testing, and verifying every script and output locally on my own machine.

---

## 6. How It Connects to My Course

This internship directly reinforces my Information Technology (S1 PJJ IT) studies at Universitas Siber Asia:
- **Algorithms & Programming (Python):** Applied recursion (nested CycloneDX SBOM traversal), graph traversal (BFS for advisory alias chains), and unit testing (`unittest`).
- **Computer Networks:** Used DNS record types (`A`, `TXT`, `NXDOMAIN`), DHCP lease lifecycles, and network flow analysis to separate C2 beaconing and tunnelling from normal enterprise traffic.
- **Information Security & Governance:** Translated written security policies (SoD matrices, SLA deadlines, CVSS 3.1, and VEX) into auditable, repeatable controls.

---

## 7. Conclusion

Completing all three projects showed me that effective cybersecurity relies as much on data hygiene—clean timestamps, deduplicated logs, and exact version parsing—as on finding attackers. If I repeated these projects, I would write edge-case unit tests *before* writing parser logic rather than after debugging failures. Next, I aim to deepen my skills in SIEM detection engineering, offensive web/cloud penetration testing, and automated DevSecOps pipelines.

---

## 8. Attachments

- Torodo Cyber Security Intern ID: `TOR-2612-K38DDB` (28 December 2026 – 25 February 2027)
- Internship Completion Certificate & Torodo College Report *(to be attached upon issuance)*
