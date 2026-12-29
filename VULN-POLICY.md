# Ghatpath Coach Lines — Vulnerability Management Procedure

**Version 2.0 · Owner: Security lead · Plan date for this cycle: Tuesday 1 December 2026**

Ghatpath Coach Lines Pvt Ltd is a fictional company created for Torodo. This procedure says how to turn SBOMs and advisories into a remediation plan. Follow it exactly. If you think a rule is wrong, follow it anyway and explain your view in `DESIGN.md`.

---

## 1. Inputs

| Input | File |
| --- | --- |
| Applications, owners, exposure, criticality | `assets.csv` |
| What each application contains | `sboms/<app>.cdx.json` (CycloneDX 1.5 JSON) |
| Advisories | `advisories/opa-feed.json` (OPA feed) and `advisories/sec-bulletins.csv` (SEC bulletins) |
| Known exploitation | `advisories/exploited.csv`, `advisories/exploit_maturity.csv` |
| Statements from the development partner | `vex/<app>.vex.json` |
| Last quarter's tickets | `tickets/tickets_last_quarter.csv` |
| Every published release of every package | `registry/releases.csv` |
| How to compare versions | `VERSION-RULES.md` |

## 2. Components

1. Read every component in every SBOM, **including components nested inside other components** (CycloneDX allows `components` inside a component, at any depth).
2. Take the ecosystem, package name and version from the component's `purl` (format `pkg:<ecosystem>/<namespace>/<name>@<version>?<qualifiers>`; the namespace is optional). Decode percent-encoding (`%3A` is `:`, `%40` is `@`) and drop the `?qualifiers` part.
   - `jsreg`: a namespace is part of the package name (`pkg:jsreg/%40ghatpath/booking-ui-kit@1.4.0` is the package `@ghatpath/booking-ui-kit`).
   - `osdeb`: the namespace (`osbase`) is the name of the operating system, **not** part of the package name.
   - `pyreg`: normalise the name as described in `VERSION-RULES.md`.
3. A component is identified by **app + ecosystem + normalised name + version** (versions compared with `VERSION-RULES.md`). If the same component is listed twice in one SBOM, count it once. The same package at two different versions in one app is two components.
4. A component with no version cannot be matched. List it in `summary.json` as `"<app>:<name>"`.
5. Internal packages (group `@ghatpath`) count as components. They have no advisories.

## 3. Advisories

1. Load both feeds. Each SEC row is one range; a SEC bulletin can have several rows.
2. **Alias groups:** two IDs belong to the same advisory if either one lists the other in `aliases`. Groups can be chains (A lists B, B lists C) and can contain IDs that have no record of their own.
3. The **primary ID** of a group is its `OPA-` ID (the lowest one, if there are several). If the group has no `OPA-` ID, use its `SEC-` ID (the lowest one). Use the ranges and CVSS vector of the primary record.
4. A group whose primary record is **withdrawn** (`withdrawn` set in the OPA feed, or `status` = `withdrawn` in the SEC file) is ignored completely.

## 4. Matching

A component is affected by an advisory group when the ecosystem and normalised package name match and its version is affected under section 5 of `VERSION-RULES.md`. Write **one finding per app + component + version + advisory group**, using the primary ID.

## 5. Severity

1. Compute the **CVSS 3.1 base score** from the primary record's vector. Use the official formula, including the CVSS **Roundup** function (round up to one decimal place, with the specification's correction for floating-point error).
2. Severity band: `critical` 9.0 to 10.0, `high` 7.0 to 8.9, `medium` 4.0 to 6.9, `low` 0.1 to 3.9.
3. If the primary record has no vector, leave `cvss_score` empty and use the band `high` until someone scores it.

## 6. Exploitation

- `active` if **any** ID of the group is in `exploited.csv` with `date_added` on or before the plan date;
- otherwise `poc` if any ID of the group has `maturity` = `poc` in `exploit_maturity.csv`;
- otherwise `none`.

## 7. VEX statements

A statement applies to a finding when its `vulnerability.name` is **any** ID of the group, and one of its `subcomponents` has the same ecosystem, the same normalised name and an **equal version** to the component. A statement about a different version does not apply.

| Statement | Effect | `vex_status` |
| --- | --- | --- |
| `not_affected` with a `justification` from the list below | The finding is not actionable: `priority` = `-`, `ticket_action` = `NOT_AFFECTED` | `not_affected` |
| `not_affected` with no justification, or one not on the list | Invalid: ignore it and count it in `summary.json` | `invalid` |
| `affected` or `under_investigation` | Actionable as normal | `affected` or `under_investigation` |
| No statement applies | Actionable as normal | `none` |

Allowed justifications: `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`.

## 8. Priority

Use `exposure` and `criticality` from `assets.csv`. Take the **first** rule that applies:

| # | Rule | Priority |
| --- | --- | --- |
| 1 | exploitation `active` and exposure `internet` or `partner` | P1 |
| 2 | exploitation `active` and band `critical` | P1 |
| 3 | exploitation `active` | P2 |
| 4 | exploitation `poc`, exposure `internet`, band `critical` or `high` | P2 |
| 5 | band `critical`, exposure `internet` or `partner` | P2 |
| 6 | band `critical` or `high` | P3 |
| 7 | exploitation `poc` | P3 |
| 8 | anything else | P4 |

Then, if the app's criticality is `mission-critical` and the priority is P3 or P4, raise it by one level (P3 becomes P2, P4 becomes P3).

**Remediation deadlines (SLA):** P1 7 days, P2 30 days, P3 90 days, P4 180 days.

## 9. Tickets

Match a finding to a ticket in `tickets_last_quarter.csv` when the **app**, the **component** (normalised name) and the **advisory group** are the same. The ticket's `advisory_id` can be any ID of the group.

| Ticket | `ticket_action` | `first_detected` |
| --- | --- | --- |
| No ticket | `NEW` | plan date |
| `open` | `EXISTING` | the ticket's `opened_on` (the clock does not restart) |
| `fixed`, but the finding is back | `REOPEN` | plan date |
| `risk_accepted`, `exception_until` on or after the plan date | `EXCEPTION_ACTIVE` | the ticket's `opened_on` |
| `risk_accepted`, `exception_until` before the plan date | `EXCEPTION_EXPIRED` | plan date |
| Finding is `NOT_AFFECTED` (any ticket or none) | `NOT_AFFECTED` | empty |

- `due_date` = `first_detected` + the SLA days of the priority. Leave it empty for `EXCEPTION_ACTIVE` and `NOT_AFFECTED`.
- `overdue` = `yes` if `due_date` is before the plan date, otherwise `no`.

**Tickets to close:** every ticket with status `open` or `risk_accepted` that has no actionable finding. The `reason` is `advisory_withdrawn` if its advisory group is withdrawn, `vex_not_affected` if its finding is `NOT_AFFECTED`, otherwise `no_longer_present`. Tickets with status `fixed` and no finding need nothing.

## 10. Upgrade plan

For each app + component + version with at least one actionable finding (anything except `NOT_AFFECTED`):

- `target_version` = the **lowest** release in `registry/releases.csv` for that ecosystem and package that is **higher than the installed version**, is **not a pre-release**, and is **not affected by any non-withdrawn advisory group** for that package (not only the ones that affect the installed version). If there is none, write `none`.
- `advisories_fixed` = the number of actionable findings on that component (0 if the target is `none`).
- `highest_priority` = the most urgent priority among those findings.
- `major_upgrade` = `yes` if the target changes the major part (`jsreg`: MAJOR; `pyreg`: first release number; `osdeb`: epoch or the first number of the upstream version), `no` if not, empty if the target is `none`.

## 11. Output files

All in a folder `out/`, UTF-8, comma-separated, with exactly these headers.

**`out/findings.csv`** — one row per finding, including `NOT_AFFECTED` ones:

```
app,component,ecosystem,installed_version,advisory_id,aliases,cvss_score,severity_band,exploitation,exposure,criticality,vex_status,priority,ticket_id,ticket_action,first_detected,due_date,overdue
```

- `component`: normalised package name. `installed_version`: the version as written in the SBOM.
- `advisory_id`: primary ID. `aliases`: the other IDs of the group, sorted, separated by `;`.
- `cvss_score`: one decimal (`9.8`) or empty. Dates: `YYYY-MM-DD`.
- Sort by app, component, installed_version, advisory_id.

**`out/tickets_to_close.csv`**

```
ticket_id,app,component,advisory_id,reason
```

**`out/upgrade_plan.csv`**

```
app,component,ecosystem,installed_version,target_version,advisories_fixed,highest_priority,major_upgrade
```

**`out/summary.json`** — exactly these keys:

```json
{
  "plan_date": "2026-12-01",
  "apps": 6,
  "components_total": 0,
  "unversioned_components": [],
  "advisories_loaded": 0,
  "withdrawn_skipped": 0,
  "findings_total": 0,
  "by_priority": {"P1": 0, "P2": 0, "P3": 0, "P4": 0},
  "not_affected_by_vex": 0,
  "invalid_vex_statements": 0,
  "overdue": 0,
  "tickets_to_close": 0,
  "by_app": {"booking-web": 0, "booking-api": 0, "payments-adapter": 0, "kiosk-firmware": 0, "depot-sync": 0, "ops-dashboard": 0}
}
```

- `components_total`: unique components over all six SBOMs (section 2), including unversioned and internal ones.
- `advisories_loaded`: number of alias groups, including withdrawn ones. `withdrawn_skipped`: withdrawn groups.
- `findings_total`: rows in `findings.csv`. `by_priority`, `overdue` and `by_app` count **actionable** findings only.
- `invalid_vex_statements`: statements that apply to a finding but were ignored as invalid.
