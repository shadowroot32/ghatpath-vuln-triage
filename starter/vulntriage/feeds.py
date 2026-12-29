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
from pathlib import Path


def load_opa(path: Path) -> list[dict]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for rec in doc["advisories"]:
        for aff in rec["affected"]:
            ranges = []
            for rg in aff.get("ranges", []):
                r = {"introduced": "0", "fixed": None, "last_affected": None}
                for event in rg["events"]:
                    r.update(event)
                ranges.append(r)
            vector = None
            for sev in rec.get("severity", []):
                if sev.get("type") == "CVSS_V3":
                    vector = sev["score"]
            out.append({"id": rec["id"], "source": "OPA", "ecosystem": aff["package"]["ecosystem"],
                        "package": aff["package"]["name"], "aliases": list(rec.get("aliases", [])),
                        "withdrawn": bool(rec.get("withdrawn")), "vector": vector,
                        "ranges": ranges, "versions": list(aff.get("versions", []))})
    return out


def load_sec(path: Path) -> list[dict]:
    """sec-bulletins.csv: one row per range; a bulletin can have several rows."""
    # TODO: read the CSV, merge rows with the same bulletin_id, empty cells -> None,
    #       status "withdrawn" -> withdrawn=True, aliases are separated by ";".
    raise NotImplementedError("load_sec is not written yet")


def alias_groups(advisories: list[dict]) -> dict[str, list[str]]:
    """Return {primary_id: [every id in the group]} (VULN-POLICY.md section 3).

    Remember: groups can be chains, and can contain IDs that have no record.
    """
    # TODO
    raise NotImplementedError("alias_groups is not written yet")
