"""The triage pipeline: VULN-POLICY.md sections 4 to 11."""
from __future__ import annotations

import csv
import functools
import json
import re
from collections import defaultdict
from datetime import date, timedelta
from pathlib import Path

from . import cvss, feeds, purl, sbom, versions

PLAN_DATE = date(2026, 12, 1)
SLA_DAYS = {1: 7, 2: 30, 3: 90, 4: 180}

ALLOWED_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}

FINDINGS_COLUMNS = [
    "app", "component", "ecosystem", "installed_version", "advisory_id", "aliases", "cvss_score",
    "severity_band", "exploitation", "exposure", "criticality", "vex_status", "priority", "ticket_id",
    "ticket_action", "first_detected", "due_date", "overdue",
]
CLOSE_COLUMNS = ["ticket_id", "app", "component", "advisory_id", "reason"]
UPGRADE_COLUMNS = [
    "app", "component", "ecosystem", "installed_version", "target_version", "advisories_fixed",
    "highest_priority", "major_upgrade",
]


def is_affected(advisory: dict, ecosystem: str, package: str, version: str) -> bool:
    eco = ecosystem.strip().lower()
    if advisory["ecosystem"].strip().lower() != eco:
        return False
    if versions.normalise_name(eco, advisory["package"]) != versions.normalise_name(eco, package):
        return False

    for exact in advisory.get("versions", []):
        if versions.compare(eco, version, exact) == 0:
            return True

    for rng in advisory.get("ranges", []):
        intro = rng.get("introduced") or "0"
        if intro != "0" and versions.compare(eco, version, intro) < 0:
            continue
        fixed = rng.get("fixed")
        last_aff = rng.get("last_affected")
        if fixed:
            if versions.compare(eco, version, fixed) < 0:
                return True
        elif last_aff:
            if versions.compare(eco, version, last_aff) <= 0:
                return True
        else:
            return True

    return False


def exploitation(group_ids: list[str], exploited_rows: list[dict], maturity_rows: list[dict],
                 plan_date: date = PLAN_DATE) -> str:
    """Return "active", "poc" or "none"."""
    gid_set = set(group_ids)
    for r in exploited_rows:
        if r["advisory_id"].strip() in gid_set:
            added = date.fromisoformat(r["date_added"].strip())
            if added <= plan_date:
                return "active"
    for r in maturity_rows:
        if r["advisory_id"].strip() in gid_set and r["maturity"].strip().lower() == "poc":
            return "poc"
    return "none"


def vex_decision(app: str, ecosystem: str, package: str, version: str, group_ids: list[str],
                 statements: list[dict]) -> str:
    """Return "not_affected", "invalid", "affected", "under_investigation" or "none"."""
    gid_set = set(group_ids)
    eco = ecosystem.strip().lower()
    norm_pkg = versions.normalise_name(eco, package)

    matched_statuses: list[str] = []
    for stmt in statements:
        vuln_name = stmt.get("vulnerability", {}).get("name", "").strip()
        if vuln_name not in gid_set:
            continue
        applies = False
        for prod in stmt.get("products", []):
            pid = prod.get("@id", "").strip()
            if pid and pid not in (app, f"app:{app}"):
                continue
            for sub in prod.get("subcomponents", []):
                sub_id = sub.get("@id", "").strip()
                if not sub_id.startswith("pkg:"):
                    continue
                p = purl.parse_purl(sub_id)
                if (
                    p["ecosystem"].strip().lower() == eco
                    and purl.package_name(p) == norm_pkg
                    and p["version"] is not None
                    and versions.compare(eco, p["version"], version) == 0
                ):
                    applies = True
                    break
            if applies:
                break
        if not applies:
            continue

        status = stmt.get("status", "").strip().lower()
        if status == "not_affected":
            just = (stmt.get("justification") or "").strip().lower()
            if just in ALLOWED_JUSTIFICATIONS:
                matched_statuses.append("not_affected")
            else:
                matched_statuses.append("invalid")
        elif status in ("affected", "under_investigation"):
            matched_statuses.append(status)

    if "not_affected" in matched_statuses:
        return "not_affected"
    if "invalid" in matched_statuses:
        return "invalid"
    if matched_statuses:
        return matched_statuses[0]
    return "none"


def priority(exploitation_level: str, exposure: str, band: str, criticality: str) -> int:
    """Return 1, 2, 3 or 4."""
    exp = exploitation_level.strip().lower()
    exps = exposure.strip().lower()
    b = band.strip().lower()
    crit = criticality.strip().lower()

    if exp == "active" and exps in ("internet", "partner"):
        p = 1
    elif exp == "active" and b == "critical":
        p = 1
    elif exp == "active":
        p = 2
    elif exp == "poc" and exps == "internet" and b in ("critical", "high"):
        p = 2
    elif b == "critical" and exps in ("internet", "partner"):
        p = 2
    elif b in ("critical", "high"):
        p = 3
    elif exp == "poc":
        p = 3
    else:
        p = 4

    if crit == "mission-critical" and p in (3, 4):
        p -= 1
    return p


def ticket_decision(ticket: dict | None, plan_date: date = PLAN_DATE) -> tuple[str, date | None]:
    """Return (ticket_action, first_detected) for an actionable finding."""
    if ticket is None:
        return "NEW", plan_date
    status = ticket["status"].strip().lower()
    if status == "open":
        return "EXISTING", date.fromisoformat(ticket["opened_on"].strip())
    if status == "fixed":
        return "REOPEN", plan_date
    if status == "risk_accepted":
        exc_until = date.fromisoformat(ticket["exception_until"].strip())
        if exc_until >= plan_date:
            return "EXCEPTION_ACTIVE", date.fromisoformat(ticket["opened_on"].strip())
        return "EXCEPTION_EXPIRED", plan_date
    return "NEW", plan_date


def upgrade_target(ecosystem: str, package: str, installed: str, releases: list[str],
                   advisories_for_package: list[dict]) -> str | None:
    eco = ecosystem.strip().lower()
    candidates = []
    for rel in releases:
        if versions.compare(eco, rel, installed) <= 0:
            continue
        if versions.is_prerelease(eco, rel):
            continue
        if any(is_affected(adv, eco, package, rel) for adv in advisories_for_package):
            continue
        candidates.append(rel)
    if not candidates:
        return None
    candidates.sort(key=functools.cmp_to_key(lambda a, b: versions.compare(eco, a, b)))
    return candidates[0]


def _is_major_upgrade(ecosystem: str, installed: str, target: str) -> bool:
    eco = ecosystem.strip().lower()
    if eco == "jsreg":
        return versions._semver_parts(installed)[0][0] != versions._semver_parts(target)[0][0]
    if eco == "pyreg":
        ki = versions._pep440_key(installed)
        kt = versions._pep440_key(target)
        return ki[0] != kt[0] or ki[1][0] != kt[1][0]
    if eco == "osdeb":
        ei, ui, _ = versions._deb_split(installed)
        et, ut, _ = versions._deb_split(target)
        if ei != et:
            return True
        mi = re.match(r"^(\d+)", ui)
        mt = re.match(r"^(\d+)", ut)
        return (int(mi.group(1)) if mi else -1) != (int(mt.group(1)) if mt else -1)
    return False


def _read_csv(path: Path) -> list[dict]:
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def run(kit: Path, out: Path) -> dict:
    """Read the kit, write out/findings.csv, out/tickets_to_close.csv, out/upgrade_plan.csv
    and out/summary.json. Return the summary dict."""
    kit = Path(kit)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)

    # 1. Muat assets, advisories, exploitation, VEX, tickets, releases
    assets_rows = _read_csv(kit / "assets.csv")
    assets = {r["app"].strip(): r for r in assets_rows}

    opa_advs = feeds.load_opa(kit / "advisories" / "opa-feed.json")
    sec_advs = feeds.load_sec(kit / "advisories" / "sec-bulletins.csv")
    all_advs = opa_advs + sec_advs

    groups = feeds.alias_groups(all_advs)  # primary_id -> [sorted group_ids]
    id_to_primary: dict[str, str] = {}
    for prim, gids in groups.items():
        for gid in gids:
            id_to_primary[gid] = prim

    records_by_id: dict[str, list[dict]] = defaultdict(list)
    for adv in all_advs:
        records_by_id[adv["id"]].append(adv)

    # Pisahkan grup aktif vs withdrawn
    active_groups: dict[str, list[dict]] = {}
    withdrawn_primaries: set[str] = set()
    for prim in groups:
        prim_recs = records_by_id.get(prim, [])
        if any(r["withdrawn"] for r in prim_recs):
            withdrawn_primaries.add(prim)
        else:
            active_groups[prim] = prim_recs

    # Kumpulkan semua advisory aktif per (ecosystem, normalised_package) untuk upgrade_target
    advs_by_pkg: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for prim, recs in active_groups.items():
        for r in recs:
            eco = r["ecosystem"].strip().lower()
            pkg = versions.normalise_name(eco, r["package"])
            advs_by_pkg[(eco, pkg)].append(r)

    exploited_rows = _read_csv(kit / "advisories" / "exploited.csv")
    maturity_rows = _read_csv(kit / "advisories" / "exploit_maturity.csv")
    ticket_rows = _read_csv(kit / "tickets" / "tickets_last_quarter.csv")

    releases_by_pkg: dict[tuple[str, str], list[str]] = defaultdict(list)
    for r in _read_csv(kit / "registry" / "releases.csv"):
        eco = r["ecosystem"].strip().lower()
        pkg = versions.normalise_name(eco, r["package"])
        releases_by_pkg[(eco, pkg)].append(r["version"].strip())

    # Muat semua file VEX
    vex_statements_by_app: dict[str, list[dict]] = defaultdict(list)
    vex_dir = kit / "vex"
    if vex_dir.exists():
        for vf in sorted(vex_dir.glob("*.vex.json")):
            doc = json.loads(vf.read_text(encoding="utf-8"))
            app_key = vf.name.replace(".vex.json", "")
            vex_statements_by_app[app_key].extend(doc.get("statements", []))

    # 2. Baca & deduplikasi komponen dari semua SBOM
    unique_components: list[dict] = []
    unversioned_components: list[str] = []

    for app_id, asset in assets.items():
        sbom_path = kit / asset["sbom_file"].strip()
        _, raw_comps = sbom.load_components(sbom_path)

        seen_for_app: list[tuple[str, str, str | None]] = []
        for c in raw_comps:
            raw_purl = c.get("purl")
            if raw_purl:
                p = purl.parse_purl(raw_purl)
                eco = p["ecosystem"].strip().lower()
                pkg = purl.package_name(p)
                ver = p["version"] or c.get("version")
            else:
                eco = ""
                pkg = (c.get("name") or "").strip().lower()
                ver = c.get("version")

            # Cek duplikat di app yang sama (pakai versions.compare jika ada versi)
            is_dup = False
            for s_eco, s_pkg, s_ver in seen_for_app:
                if s_eco == eco and s_pkg == pkg:
                    if ver is None and s_ver is None:
                        is_dup = True
                        break
                    if ver is not None and s_ver is not None and eco:
                        if versions.compare(eco, ver, s_ver) == 0:
                            is_dup = True
                            break
            if is_dup:
                continue

            seen_for_app.append((eco, pkg, ver))
            unique_components.append({
                "app": app_id,
                "ecosystem": eco,
                "component": pkg,
                "installed_version": ver,
            })
            if ver is None:
                unversioned_components.append(f"{app_id}:{pkg}")

    # Indeks tiket berdasarkan (app, primary_id)
    tickets_by_app_prim: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for t in ticket_rows:
        t_app = t["app"].strip()
        t_adv = t["advisory_id"].strip()
        t_prim = id_to_primary.get(t_adv, t_adv)
        tickets_by_app_prim[(t_app, t_prim)].append(t)

    # 3. Cocokkan komponen ke grup advisory aktif
    findings: list[dict] = []
    actionable_ticket_ids: set[str] = set()
    not_affected_ticket_ids: set[str] = set()
    invalid_vex_count = 0

    for comp in unique_components:
        ver = comp["installed_version"]
        if ver is None:
            continue
        app_id = comp["app"]
        eco = comp["ecosystem"]
        pkg = comp["component"]
        asset = assets[app_id]
        exposure = asset["exposure"].strip()
        criticality = asset["criticality"].strip()

        for prim, prim_recs in active_groups.items():
            # Cari record primer yang mengenai komponen ini
            matching_rec = None
            for r in prim_recs:
                if is_affected(r, eco, pkg, ver):
                    matching_rec = r
                    break
            if matching_rec is None:
                continue

            gids = groups[prim]
            other_aliases = sorted(x for x in gids if x != prim)

            vec = matching_rec.get("vector")
            if vec:
                score = cvss.base_score(vec)
                score_str = f"{score:.1f}"
                band = cvss.severity_band(score)
            else:
                score = None
                score_str = ""
                band = cvss.severity_band(None)

            exp_level = exploitation(gids, exploited_rows, maturity_rows, PLAN_DATE)
            v_status = vex_decision(app_id, eco, pkg, ver, gids, vex_statements_by_app.get(app_id, []))
            if v_status == "invalid":
                invalid_vex_count += 1

            # Cari tiket yang cocok (app + normalised component + advisory group)
            matched_ticket = None
            for t in tickets_by_app_prim.get((app_id, prim), []):
                if versions.normalise_name(eco, t["component"]) == pkg:
                    matched_ticket = t
                    break
            t_id = matched_ticket["ticket_id"].strip() if matched_ticket else ""

            if v_status == "not_affected":
                prio_str = "-"
                t_action = "NOT_AFFECTED"
                first_det_str = ""
                due_str = ""
                overdue_str = "no"
                if t_id:
                    not_affected_ticket_ids.add(t_id)
            else:
                prio_int = priority(exp_level, exposure, band, criticality)
                prio_str = f"P{prio_int}"
                t_action, first_det = ticket_decision(matched_ticket, PLAN_DATE)
                first_det_str = first_det.isoformat() if first_det else ""
                if t_action == "EXCEPTION_ACTIVE":
                    due_str = ""
                    overdue_str = "no"
                else:
                    due_dt = first_det + timedelta(days=SLA_DAYS[prio_int])
                    due_str = due_dt.isoformat()
                    overdue_str = "yes" if due_dt < PLAN_DATE else "no"
                if t_id:
                    actionable_ticket_ids.add(t_id)

            findings.append({
                "app": app_id,
                "component": pkg,
                "ecosystem": eco,
                "installed_version": ver,
                "advisory_id": prim,
                "aliases": ";".join(other_aliases),
                "cvss_score": score_str,
                "severity_band": band,
                "exploitation": exp_level,
                "exposure": exposure,
                "criticality": criticality,
                "vex_status": v_status,
                "priority": prio_str,
                "ticket_id": t_id,
                "ticket_action": t_action,
                "first_detected": first_det_str,
                "due_date": due_str,
                "overdue": overdue_str,
            })

    findings.sort(key=lambda r: (r["app"], r["component"], r["installed_version"], r["advisory_id"]))

    # 4. Tickets to close
    tickets_to_close: list[dict] = []
    for t in ticket_rows:
        status = t["status"].strip().lower()
        if status not in ("open", "risk_accepted"):
            continue
        t_id = t["ticket_id"].strip()
        if t_id in actionable_ticket_ids:
            continue
        t_adv = t["advisory_id"].strip()
        t_prim = id_to_primary.get(t_adv, t_adv)
        if t_prim in withdrawn_primaries:
            reason = "advisory_withdrawn"
        elif t_id in not_affected_ticket_ids:
            reason = "vex_not_affected"
        else:
            reason = "no_longer_present"
        tickets_to_close.append({
            "ticket_id": t_id,
            "app": t["app"].strip(),
            "component": t["component"].strip(),
            "advisory_id": t_adv,
            "reason": reason,
        })
    tickets_to_close.sort(key=lambda r: r["ticket_id"])

    # 5. Upgrade plan
    actionable_by_comp: dict[tuple[str, str, str, str], list[dict]] = defaultdict(list)
    for f in findings:
        if f["ticket_action"] != "NOT_AFFECTED":
            key = (f["app"], f["component"], f["ecosystem"], f["installed_version"])
            actionable_by_comp[key].append(f)

    upgrade_rows: list[dict] = []
    for (app_id, pkg, eco, ver), flist in sorted(actionable_by_comp.items()):
        target = upgrade_target(
            eco, pkg, ver,
            releases_by_pkg.get((eco, pkg), []),
            advs_by_pkg.get((eco, pkg), []),
        )
        best_prio = min(int(f["priority"][1:]) for f in flist)
        if target is None:
            target_str = "none"
            fixed_cnt = 0
            major_str = ""
        else:
            target_str = target
            fixed_cnt = len(flist)
            major_str = "yes" if _is_major_upgrade(eco, ver, target) else "no"
        upgrade_rows.append({
            "app": app_id,
            "component": pkg,
            "ecosystem": eco,
            "installed_version": ver,
            "target_version": target_str,
            "advisories_fixed": fixed_cnt,
            "highest_priority": f"P{best_prio}",
            "major_upgrade": major_str,
        })

    # 6. Tulis 4 file output di out/ dengan LF konsisten agar CI tidak diff
    with open(out / "findings.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FINDINGS_COLUMNS, lineterminator="\n")
        w.writeheader()
        w.writerows(findings)

    with open(out / "tickets_to_close.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CLOSE_COLUMNS, lineterminator="\n")
        w.writeheader()
        w.writerows(tickets_to_close)

    with open(out / "upgrade_plan.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=UPGRADE_COLUMNS, lineterminator="\n")
        w.writeheader()
        w.writerows(upgrade_rows)

    by_priority = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    by_app = {a: 0 for a in assets}
    not_affected_cnt = 0
    overdue_cnt = 0
    for f in findings:
        if f["ticket_action"] == "NOT_AFFECTED":
            not_affected_cnt += 1
        else:
            by_priority[f["priority"]] += 1
            by_app[f["app"]] += 1
            if f["overdue"] == "yes":
                overdue_cnt += 1

    summary = {
        "plan_date": PLAN_DATE.isoformat(),
        "apps": len(assets),
        "components_total": len(unique_components),
        "unversioned_components": sorted(unversioned_components),
        "advisories_loaded": len(groups),
        "withdrawn_skipped": len(withdrawn_primaries),
        "findings_total": len(findings),
        "by_priority": by_priority,
        "not_affected_by_vex": not_affected_cnt,
        "invalid_vex_statements": invalid_vex_count,
        "overdue": overdue_cnt,
        "tickets_to_close": len(tickets_to_close),
        "by_app": by_app,
    }
    with open(out / "summary.json", "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(summary, indent=2) + "\n")
    return summary