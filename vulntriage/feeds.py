"""Load the two advisory feeds into one shape.

Every advisory becomes a dict:
    {"id", "source": "OPA"|"SEC", "ecosystem", "package", "aliases": [..],
     "withdrawn": bool, "vector": str|None,
     "ranges": [{"introduced", "fixed", "last_affected"}, ...],   # fixed / last_affected may be None
     "versions": [..]}
"""
from __future__ import annotations

import csv
import json
from collections import defaultdict, deque
from pathlib import Path


def load_opa(path: Path) -> list[dict]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for rec in doc["advisories"]:
        for aff in rec["affected"]:
            ranges = []
            for rg in aff.get("ranges", []):
                r = None
                for event in rg["events"]:
                    if "introduced" in event:
                        if r is not None:
                            ranges.append(r)
                        r = {"introduced": event["introduced"], "fixed": None, "last_affected": None}
                    else:
                        if r is None:
                            r = {"introduced": "0", "fixed": None, "last_affected": None}
                        r.update(event)
                if r is not None:
                    ranges.append(r)
            vector = None
            for sev in rec.get("severity", []):
                if sev.get("type") == "CVSS_V3":
                    vector = sev["score"]
            out.append({
                "id": rec["id"],
                "source": "OPA",
                "ecosystem": aff["package"]["ecosystem"],
                "package": aff["package"]["name"],
                "aliases": list(rec.get("aliases", [])),
                "withdrawn": bool(rec.get("withdrawn")),
                "vector": vector,
                "ranges": ranges,
                "versions": list(aff.get("versions", [])),
            })
    return out


def load_sec(path: Path) -> list[dict]:
    """sec-bulletins.csv: one row per range; a bulletin can have several rows."""
    grouped: dict[tuple[str, str, str], dict] = {}
    with open(path, encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            bid = row["bulletin_id"].strip()
            eco = row["ecosystem"].strip()
            pkg = row["package"].strip()
            key = (bid, eco, pkg)

            aliases = [a.strip() for a in row.get("aliases", "").split(";") if a.strip()]
            withdrawn = row.get("status", "").strip().lower() == "withdrawn"
            vector = row.get("cvss_vector", "").strip() or None
            rng = {
                "introduced": row.get("introduced", "").strip() or "0",
                "fixed": row.get("fixed", "").strip() or None,
                "last_affected": row.get("last_affected", "").strip() or None,
            }

            if key not in grouped:
                grouped[key] = {
                    "id": bid,
                    "source": "SEC",
                    "ecosystem": eco,
                    "package": pkg,
                    "aliases": list(dict.fromkeys(aliases)),
                    "withdrawn": withdrawn,
                    "vector": vector,
                    "ranges": [rng],
                    "versions": [],
                }
            else:
                rec = grouped[key]
                rec["ranges"].append(rng)
                for a in aliases:
                    if a not in rec["aliases"]:
                        rec["aliases"].append(a)
                if withdrawn:
                    rec["withdrawn"] = True
                if not rec["vector"] and vector:
                    rec["vector"] = vector
    return list(grouped.values())


def alias_groups(advisories: list[dict]) -> dict[str, list[str]]:
    """Return {primary_id: [every id in the group]} (VULN-POLICY.md section 3).

    Remember: groups can be chains, and can contain IDs that have no record.
    """
    adj: dict[str, set[str]] = defaultdict(set)
    for adv in advisories:
        aid = adv["id"].strip()
        adj.setdefault(aid, set())
        for al in adv.get("aliases", []):
            al = al.strip()
            if al:
                adj[aid].add(al)
                adj[al].add(aid)

    visited: set[str] = set()
    groups: dict[str, list[str]] = {}

    for node in adj:
        if node in visited:
            continue
        comp: list[str] = []
        q = deque([node])
        visited.add(node)
        while q:
            cur = q.popleft()
            comp.append(cur)
            for nxt in adj[cur]:
                if nxt not in visited:
                    visited.add(nxt)
                    q.append(nxt)
        comp.sort()
        opa_ids = [x for x in comp if x.startswith("OPA-")]
        sec_ids = [x for x in comp if x.startswith("SEC-")]
        if opa_ids:
            primary = opa_ids[0]
        elif sec_ids:
            primary = sec_ids[0]
        else:
            primary = comp[0]
        groups[primary] = comp

    return groups