# Design & Engineering Notes — `vulntriage`

## 1. How to Run

Requires **Python 3.10+** (standard library only; no third-party version or CVSS packages). Run from the repository root:

```bash
python -m unittest discover -s tests -v
python triage.py --kit . --out out
python tools/check_outputs.py --out out --kit .
```

## 2. Planted Starter Bugs Found and Fixed

Four defects were identified in the contractor's starter code and covered with regression tests in `tests/test_policy_and_bugs.py` (in addition to the starter tests):

| # | File | Function | What Went Wrong & Effect on Results | Catching Tests |
| --- | --- | --- | --- | --- |
| 1 | `vulntriage/cvss.py` | `base_score()` | Used Python's `round(..., 1)` instead of the official CVSS 3.1 `Roundup` function (Appendix A). Under-scored vectors near decimal boundaries (e.g., `8.7` instead of `8.8`, and `8.9` instead of `9.0`), which could downgrade a `critical` finding to `high`. | `test_cvss.Cvss.test_roundup`, `test_policy_and_bugs.StarterBugRegressions.test_bug1_cvss_roundup_spec` |
| 2 | `vulntriage/purl.py` | `parse_purl()` | Failed to strip `?qualifiers` before splitting `@version` and did not URL-decode (`unquote`) the version string. Debian epoch versions like `1%3A8.4p1-5?arch=amd64&distro=bookworm` failed to parse and broke version matching. | `test_purl.Purl.test_osdeb_epoch_and_qualifiers`, `test_policy_and_bugs.StarterBugRegressions.test_bug2_purl_strips_qualifiers_and_decodes_version` |
| 3 | `vulntriage/versions.py` | `semver_compare()` | Compared two numeric pre-release identifiers lexicographically as strings (`"10" < "9"`) instead of integers (`10 > 9`), causing false positives/negatives on SemVer pre-release ranges. | `test_versions.VersionVectors.test_jsreg`, `test_policy_and_bugs.StarterBugRegressions.test_bug3_semver_numeric_prerelease_comparison` |
| 4 | `vulntriage/sbom.py` | `load_components()` | Only iterated over top-level `doc["components"]` and ignored nested `components` arrays inside components (not caught by starter tests). Missed transitive/nested dependencies and under-counted total components below 315. | `test_policy_and_bugs.StarterBugRegressions.test_bug4_sbom_reads_nested_components`, `test_policy_and_bugs.PolicyTables.test_end_to_end_component_count_is_315` |

## 3. Policy Interpretations & Edge Cases

* **Multi-event OPA ranges:** `load_opa()` splits an OSV `events` list whenever a new `introduced` event appears, ensuring multiple affected intervals inside a single range block are evaluated independently.
* **Alias groups & withdrawn records:** `alias_groups()` builds an undirected graph across all `id` and `aliases` fields (including chains and external IDs without local records), picks the lexicographically lowest `OPA-` ID (or `SEC-` ID if no `OPA-` exists) as primary, and skips the entire group if the primary record is marked withdrawn.
* **VEX precedence:** If multiple VEX statements match the same `(app, component, equal version, advisory group)`, a valid `not_affected` takes precedence; an invalid `not_affected` (missing or unapproved justification) is ignored for prioritisation and counted in `invalid_vex_statements`.
* **Component deduplication:** Components within the same app are deduplicated using ecosystem-aware version equality (`versions.compare == 0`), so `2.0` and `2.0.0` in `pyreg` or `2.1.0+build.77` and `2.1.0` in `jsreg` are counted once.
* **Upgrade targets:** `upgrade_target()` checks candidate releases against *all* non-withdrawn advisory groups for that package (not only the advisories affecting the installed version) and excludes pre-releases.
