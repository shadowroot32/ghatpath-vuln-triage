# Viva Preparation — Written Answers

**Name:** Mustofa Habibi Bafadhal · **Intern ID:** `TOR-2612-K38DDB` · **Field:** Cyber Security

---

### 1. Why did you choose this method and not another one?

I chose to build modular, offline Python scripts using only the standard library instead of doing manual spreadsheet analysis or relying on third-party wrappers. In real security operations, manual spreadsheets silently drop leading zeros, misinterpret mixed date formats (`DD/MM/YYYY` vs `YYYY-MM-DD`), and cannot be re-run reliably next month. Writing deterministic Python scripts—backed by unit tests and GitHub Actions CI in Task 4—guarantees that anyone can clone my repository, re-run the exact same analysis on fresh monthly data, and reproduce every single number without human error.

---

### 2. How do you know your result is right?

I verified my results at three levels:
1. **Automated unit tests & test vectors:** In Task 3, all 8 starter tests passed; in Task 4, all 63 version comparison vectors (in both directions) and 36 total unit tests (16 starter + 20 custom policy/regression tests) passed.
2. **Independent validation scripts & CI:** Every project passed the provided validation suites with **0 FAIL** (`check_findings.py`: 17 PASS in Task 2; `check_hunt.py`: 18 PASS in Task 3; `check_outputs.py`: 17 PASS in Task 4, plus a green GitHub Actions run verifying committed outputs match fresh execution).
3. **Cross-checking real-world signals:** Every malicious finding aligned with independent clues—for example, `BGM-CTR-02`'s beacon started on Tuesday right before the depot reported slowness, `HQ-LT-ACC07`'s first DGA domain resolved on 19 November matching the ISP alert, and decoding the H3 DNS tunnel recovered a valid, readable 1,200-line CSV (`bookings_nov2026.csv`).

---

### 3. What was the hardest problem, and how did you solve it?

The hardest problem was reconciling subtle specification edge cases in **Task 4**, especially finding the fourth planted starter bug and getting cross-platform CI green. Unlike the first three starter bugs, the missing nested-component traversal in `sbom.py` was not caught by the starter tests; I only caught it by comparing my component count against the documented 315 unique components, then writing a recursive walker and a failing regression test first. On top of that, implementing Debian's `~` version sorting (where `~` sorts before the end of a string) and resolving the Windows CRLF vs Linux LF line-ending mismatch in GitHub Actions required careful step-by-step debugging of both code and environment behaviour.

---

### 4. What would change if the data were ten times bigger, or wrong in some places?

- **If the data were 10x bigger:** Loading all DNS logs or SBOM/advisory pairs into plain Python lists and doing nested loops would become slow and memory-heavy. I would switch to streaming parsers (generators/iterators) for logs, pre-index advisories by `(ecosystem, normalised_package)` in hash maps (as I already started doing for `advs_by_pkg` in Task 4), and store intermediate records in SQLite or DuckDB for indexed queries.
- **If the data were wrong or incomplete:** My scripts already isolate damaged log lines (5 skipped in Task 3), deduplicate exact duplicates (57 removed in Task 3), handle unversioned SBOM components (`booking-web:pol-cache` and `ops-dashboard:mor-uuid` logged separately), and reject invalid VEX statements. For production scale, I would add strict schema validation at ingestion, alert whenever damaged-line rates exceed a threshold, and quarantine malformed records into an audit log rather than failing silently.

---

### 5. Which part did you do without any help?

I independently set up and managed my local development environment, Git repositories, and GitHub Actions workflows; executed all exploration, decoding, testing, and validation commands locally; inspected raw terminal outputs and CSV/JSON structures to verify every anomaly (including the post-exit VPN exfiltration in Task 2, the three compromised hosts in Task 3, and the CI failure logs in Task 4); and verified that every public repository opened cleanly and passed all automated checks before submission.
