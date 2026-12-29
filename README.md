# Ghatpath Coach Lines — SBOM Vulnerability Triage Tool (`vulntriage`)

Automated offline SBOM vulnerability triage tool for **Task 4 (Capstone)**, built with Python 3.10+ standard library only. Reads CycloneDX 1.5 SBOMs, OPA/SEC advisory feeds, exploitation lists, OpenVEX statements, last-quarter tickets, and package release registries to generate prioritised remediation plans.

## GitHub Actions CI

* **Latest green workflow run:** `https://github.com/shadowroot32/ghatpath-vuln-triage/actions/runs/52465112422` *(update this URL with the direct link to your green Actions run after pushing)*

## How to Run

```bash
# 1. Run all 36 unit tests (16 starter + 20 new policy & regression tests)
python -m unittest discover -s tests -v

# 2. Run the triage pipeline
python triage.py --kit . --out out

# 3. Validate all 4 generated output files
python tools/check_outputs.py --out out --kit .
```

## Deliverables

- `vulntriage/` (`versions.py`, `purl.py`, `sbom.py`, `cvss.py`, `feeds.py`, `pipeline.py`) & `triage.py`
- `tests/` (36 passing unit tests: 16 starter + 20 new tests in `tests/test_policy_and_bugs.py`)
- `.github/workflows/ci.yml`
- `out/findings.csv`, `out/tickets_to_close.csv`, `out/upgrade_plan.csv`, `out/summary.json`
- `REMEDIATION-PLAN.md`, `EXEC-SUMMARY.md`, `DESIGN.md`

## Validation Output (`tools/check_outputs.py`)

```text
[PASS] 1. out/ has findings.csv, tickets_to_close.csv, upgrade_plan.csv, summary.json
[PASS] 2. findings.csv has exactly the policy header
[PASS] 3. findings.csv uses only allowed values
[PASS] 4. app, exposure and criticality agree with assets.csv
[PASS] 5. advisory_id and aliases are known IDs, aliases sorted, primary ID is OPA when the group has one
[PASS] 6. cvss_score has one decimal and matches severity_band (empty score -> high)
[PASS] 7. NOT_AFFECTED rows (and only they) have priority '-', no dates and vex_status not_affected
[PASS] 8. ticket_action, ticket_id, first_detected, due_date (SLA) and overdue agree with each other and the tickets file
[PASS] 9. every installed_version appears in that app's SBOM
[PASS] 10. findings.csv has no duplicate app+component+version+advisory rows
[PASS] 11. findings.csv is sorted by app, component, installed_version, advisory_id
[PASS] 12. upgrade_plan.csv has exactly the policy header
[PASS] 13. upgrade_plan.csv: one row per actionable component, targets exist in the registry, counts agree
[PASS] 14. tickets_to_close.csv: header, known open/risk_accepted tickets, allowed reasons, none still actionable
[PASS] 15. summary.json is valid JSON with exactly the policy keys
[PASS] 16. summary.json counts agree with findings.csv and tickets_to_close.csv
[PASS] 17. components_total, advisories_loaded, withdrawn_skipped and unversioned_components are well-formed

17 PASS, 0 FAIL
```