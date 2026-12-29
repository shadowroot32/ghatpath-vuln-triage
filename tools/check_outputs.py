#!/usr/bin/env python3
"""Shape and consistency checker for Task 4 outputs (Torodo, Cyber Security).

    python tools/check_outputs.py                 # checks ./out against the kit data
    python tools/check_outputs.py --out out --kit .

It checks that your four files have the right columns, allowed values, sort
order and internal consistency (dates, SLAs, counts in summary.json, links
between the files). It does NOT know the right answers: passing every check
does not mean your findings are correct. Paste its output in your README.
Standard library only.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from datetime import date, timedelta
from pathlib import Path

PLAN = date(2026, 12, 1)
SLA = {"P1": 7, "P2": 30, "P3": 90, "P4": 180}
FC = ["app", "component", "ecosystem", "installed_version", "advisory_id", "aliases", "cvss_score", "severity_band",
      "exploitation", "exposure", "criticality", "vex_status", "priority", "ticket_id", "ticket_action",
      "first_detected", "due_date", "overdue"]
UC = ["app", "component", "ecosystem", "installed_version", "target_version", "advisories_fixed", "highest_priority",
      "major_upgrade"]
CC = ["ticket_id", "app", "component", "advisory_id", "reason"]
SUMMARY_KEYS = ["plan_date", "apps", "components_total", "unversioned_components", "advisories_loaded",
                "withdrawn_skipped", "findings_total", "by_priority", "not_affected_by_vex", "invalid_vex_statements",
                "overdue", "tickets_to_close", "by_app"]
ENUM = {"ecosystem": {"jsreg", "pyreg", "osdeb"}, "severity_band": {"critical", "high", "medium", "low"},
        "exploitation": {"active", "poc", "none"}, "exposure": {"internet", "partner", "internal"},
        "criticality": {"mission-critical", "high", "medium", "low"},
        "vex_status": {"not_affected", "invalid", "affected", "under_investigation", "none"},
        "priority": {"P1", "P2", "P3", "P4", "-"},
        "ticket_action": {"NEW", "EXISTING", "REOPEN", "EXCEPTION_ACTIVE", "EXCEPTION_EXPIRED", "NOT_AFFECTED"},
        "overdue": {"yes", "no"}}

results = []


def check(name, ok, detail=""):
    results.append((bool(ok), name, detail))


def read_csv(p):
    with open(p, newline="", encoding="utf-8") as f:
        r = csv.DictReader(f)
        return r.fieldnames or [], list(r)


def iso(s):
    try:
        return date.fromisoformat(s)
    except ValueError:
        return None


def band_of(score):
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("out"))
    ap.add_argument("--kit", type=Path, default=None)
    a = ap.parse_args()
    kit = a.kit
    if kit is None:
        for d in [Path.cwd(), *Path.cwd().parents]:
            if (d / "sboms").is_dir() and (d / "advisories").is_dir():
                kit = d
                break
    if kit is None:
        sys.exit("Could not find the kit data (sboms/, advisories/). Use --kit.")
    out = a.out
    files = {n: out / n for n in ("findings.csv", "tickets_to_close.csv", "upgrade_plan.csv", "summary.json")}
    missing = [n for n, p in files.items() if not p.is_file()]
    check("1. out/ has findings.csv, tickets_to_close.csv, upgrade_plan.csv, summary.json", not missing,
          f"missing: {missing}" if missing else "")
    if missing:
        return report()

    _, assets = read_csv(kit / "assets.csv")
    assets = {r["app"]: r for r in assets}
    _, tickets = read_csv(kit / "tickets" / "tickets_last_quarter.csv")
    tickets = {t["ticket_id"]: t for t in tickets}
    ids = set()
    for x in json.loads((kit / "advisories" / "opa-feed.json").read_text(encoding="utf-8"))["advisories"]:
        ids |= {x["id"], *x.get("aliases", [])}
    _, sec = read_csv(kit / "advisories" / "sec-bulletins.csv")
    ids |= {r["bulletin_id"] for r in sec}
    for r in sec:
        ids |= {x for x in r["aliases"].split(";") if x}
    sbom_text = {app: (kit / r["sbom_file"]).read_text(encoding="utf-8") for app, r in assets.items()}
    _, rel = read_csv(kit / "registry" / "releases.csv")
    reg = {}
    for r in rel:
        reg.setdefault((r["ecosystem"], re.sub(r"[-_.]+", "-", r["package"]).lower() if r["ecosystem"] == "pyreg"
                        else r["package"].lower()), set()).add(r["version"])

    # ---------------------------------------------------------------- findings.csv
    head, F = read_csv(files["findings.csv"])
    check("2. findings.csv has exactly the policy header", head == FC, f"got {head}" if head != FC else "")
    if head != FC:
        return report()
    bad = [(i + 2, k, r[k]) for i, r in enumerate(F) for k, allowed in ENUM.items() if r[k] not in allowed]
    check("3. findings.csv uses only allowed values", not bad, f"first problems: {bad[:5]}")
    bad = [i + 2 for i, r in enumerate(F) if r["app"] not in assets or r["exposure"] != assets[r["app"]]["exposure"]
           or r["criticality"] != assets[r["app"]]["criticality"]]
    check("4. app, exposure and criticality agree with assets.csv", not bad, f"rows {bad[:8]}")
    bad = []
    for i, r in enumerate(F):
        al = [x for x in r["aliases"].split(";") if x]
        if r["advisory_id"] not in ids or any(x not in ids for x in al) or al != sorted(al) or r["advisory_id"] in al:
            bad.append(i + 2)
        elif r["advisory_id"].startswith("SEC-") and any(x.startswith("OPA-") for x in al):
            bad.append(i + 2)
    check("5. advisory_id and aliases are known IDs, aliases sorted, primary ID is OPA when the group has one",
          not bad, f"rows {bad[:8]}")
    bad = []
    for i, r in enumerate(F):
        s = r["cvss_score"]
        if s == "":
            if r["severity_band"] != "high":
                bad.append(i + 2)
        elif not re.fullmatch(r"\d{1,2}\.\d", s) or float(s) > 10 or band_of(float(s)) != r["severity_band"]:
            bad.append(i + 2)
    check("6. cvss_score has one decimal and matches severity_band (empty score -> high)", not bad, f"rows {bad[:8]}")
    bad = []
    for i, r in enumerate(F):
        na = r["ticket_action"] == "NOT_AFFECTED"
        if na != (r["priority"] == "-") or (na and (r["first_detected"] or r["due_date"] or r["vex_status"] != "not_affected"
                                                     or r["overdue"] != "no")):
            bad.append(i + 2)
        if not na and r["vex_status"] == "not_affected":
            bad.append(i + 2)
    check("7. NOT_AFFECTED rows (and only they) have priority '-', no dates and vex_status not_affected", not bad,
          f"rows {sorted(set(bad))[:8]}")
    bad = []
    for i, r in enumerate(F):
        if r["ticket_action"] == "NOT_AFFECTED":
            continue
        fd, dd = iso(r["first_detected"]), iso(r["due_date"]) if r["due_date"] else None
        t = tickets.get(r["ticket_id"]) if r["ticket_id"] else None
        act = r["ticket_action"]
        ok = fd is not None
        if act in ("NEW", "REOPEN", "EXCEPTION_EXPIRED"):
            ok = ok and fd == PLAN
        if act == "NEW":
            ok = ok and not r["ticket_id"]
        if act in ("EXISTING", "EXCEPTION_ACTIVE", "REOPEN", "EXCEPTION_EXPIRED"):
            ok = ok and t is not None and t["app"] == r["app"]
        if act in ("EXISTING", "EXCEPTION_ACTIVE") and t is not None:
            ok = ok and fd == iso(t["opened_on"])
        want_status = {"EXISTING": "open", "REOPEN": "fixed", "EXCEPTION_ACTIVE": "risk_accepted",
                       "EXCEPTION_EXPIRED": "risk_accepted"}.get(act)
        if want_status and t is not None:
            ok = ok and t["status"] == want_status
        if act == "EXCEPTION_ACTIVE":
            ok = ok and r["due_date"] == "" and t is not None and iso(t["exception_until"]) >= PLAN
        elif act == "EXCEPTION_EXPIRED":
            ok = ok and t is not None and iso(t["exception_until"]) < PLAN
        if act != "EXCEPTION_ACTIVE":
            ok = ok and fd is not None and dd == fd + timedelta(days=SLA[r["priority"]])
        ok = ok and r["overdue"] == ("yes" if dd is not None and dd < PLAN else "no")
        if r["ticket_id"] and r["ticket_id"] not in tickets:
            ok = False
        if not ok:
            bad.append(i + 2)
    check("8. ticket_action, ticket_id, first_detected, due_date (SLA) and overdue agree with each other and the tickets file",
          not bad, f"rows {bad[:8]}")
    bad = [i + 2 for i, r in enumerate(F) if r["installed_version"] not in sbom_text[r["app"]]]
    check("9. every installed_version appears in that app's SBOM", not bad, f"rows {bad[:8]}")
    keys = [(r["app"], r["component"], r["installed_version"], r["advisory_id"]) for r in F]
    check("10. findings.csv has no duplicate app+component+version+advisory rows", len(keys) == len(set(keys)),
          f"{len(keys) - len(set(keys))} duplicates")
    check("11. findings.csv is sorted by app, component, installed_version, advisory_id", keys == sorted(keys))

    # ---------------------------------------------------------------- upgrade_plan.csv
    head, U = read_csv(files["upgrade_plan.csv"])
    check("12. upgrade_plan.csv has exactly the policy header", head == UC, f"got {head}" if head != UC else "")
    if head == UC:
        act = {}
        for r in F:
            if r["ticket_action"] != "NOT_AFFECTED":
                act.setdefault((r["app"], r["component"], r["installed_version"]), []).append(r)
        ukeys = [(r["app"], r["component"], r["installed_version"]) for r in U]
        problems = []
        if sorted(ukeys) != sorted(act):
            problems.append(f"{len(set(act) - set(ukeys))} actionable components have no row, "
                            f"{len(set(ukeys) - set(act))} rows have no actionable finding")
        if ukeys != sorted(ukeys):
            problems.append("not sorted by app, component, installed_version")
        for i, r in enumerate(U):
            rows = act.get((r["app"], r["component"], r["installed_version"]), [])
            none = r["target_version"] == "none"
            if not none and r["target_version"] not in reg.get((r["ecosystem"], r["component"]), set()):
                problems.append(f"row {i + 2}: target {r['target_version']} is not in registry/releases.csv")
            if rows:
                if r["advisories_fixed"] != str(0 if none else len(rows)):
                    problems.append(f"row {i + 2}: advisories_fixed")
                if r["highest_priority"] != min(x["priority"] for x in rows):
                    problems.append(f"row {i + 2}: highest_priority")
            if (r["major_upgrade"] == "") != none or r["major_upgrade"] not in ("yes", "no", ""):
                problems.append(f"row {i + 2}: major_upgrade")
        check("13. upgrade_plan.csv: one row per actionable component, targets exist in the registry, counts agree",
              not problems, "; ".join(problems[:6]))

    # ---------------------------------------------------------------- tickets_to_close.csv
    head, C = read_csv(files["tickets_to_close.csv"])
    problems = [] if head == CC else [f"header {head}"]
    actionable_tickets = {r["ticket_id"] for r in F if r["ticket_id"] and r["ticket_action"] != "NOT_AFFECTED"}
    for r in C if head == CC else []:
        t = tickets.get(r["ticket_id"])
        if t is None:
            problems.append(f"{r['ticket_id']} not in the tickets file")
            continue
        if t["status"] not in ("open", "risk_accepted"):
            problems.append(f"{r['ticket_id']} has status {t['status']}")
        if r["reason"] not in ("advisory_withdrawn", "vex_not_affected", "no_longer_present"):
            problems.append(f"{r['ticket_id']} reason {r['reason']}")
        if r["ticket_id"] in actionable_tickets:
            problems.append(f"{r['ticket_id']} still has an actionable finding")
    check("14. tickets_to_close.csv: header, known open/risk_accepted tickets, allowed reasons, none still actionable",
          not problems, "; ".join(problems[:6]))

    # ---------------------------------------------------------------- summary.json
    try:
        S = json.loads(files["summary.json"].read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        check("15. summary.json is valid JSON with exactly the policy keys", False, str(e))
        return report()
    check("15. summary.json is valid JSON with exactly the policy keys", list(S) == SUMMARY_KEYS or set(S) == set(SUMMARY_KEYS),
          f"got {list(S)}")
    A = [r for r in F if r["ticket_action"] != "NOT_AFFECTED"]
    expect = {"plan_date": "2026-12-01", "apps": len(assets), "findings_total": len(F),
              "by_priority": {p: sum(r["priority"] == p for r in A) for p in ("P1", "P2", "P3", "P4")},
              "not_affected_by_vex": len(F) - len(A), "overdue": sum(r["overdue"] == "yes" for r in A),
              "tickets_to_close": len(C), "by_app": {app: sum(r["app"] == app for r in A) for app in assets},
              "invalid_vex_statements": len({(r["app"], r["component"], r["installed_version"], r["advisory_id"])
                                             for r in F if r["vex_status"] == "invalid"})}
    wrong = [k for k, v in expect.items() if S.get(k) != v]
    check("16. summary.json counts agree with findings.csv and tickets_to_close.csv", not wrong,
          "; ".join(f"{k}: file {S.get(k)!r}, csv {expect[k]!r}" for k in wrong[:4]))
    ok = (isinstance(S.get("components_total"), int) and isinstance(S.get("advisories_loaded"), int)
          and isinstance(S.get("withdrawn_skipped"), int) and 0 < S["withdrawn_skipped"] < S["advisories_loaded"]
          and isinstance(S.get("unversioned_components"), list)
          and all(isinstance(x, str) and x.split(":")[0] in assets for x in S["unversioned_components"]))
    check("17. components_total, advisories_loaded, withdrawn_skipped and unversioned_components are well-formed", ok)
    return report()


def report():
    for ok, name, detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"\n         {detail}" if detail and not ok else ""))
    n = sum(ok for ok, _, _ in results)
    print(f"\n{n} PASS, {len(results) - n} FAIL")
    return 0 if n == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
