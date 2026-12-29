"""The triage pipeline: VULN-POLICY.md sections 4 to 11.

Suggested order of work (each step can be unit-tested on its own):
    1. is_affected            - ranges and explicit versions (VERSION-RULES.md section 5)
    2. exploitation           - exploited.csv / exploit_maturity.csv, any ID of the group, date rule
    3. vex_decision           - which statement applies, valid or invalid
    4. priority               - the 8-row table plus the mission-critical raise
    5. ticket_decision        - NEW / EXISTING / REOPEN / EXCEPTION_* and the dates
    6. upgrade_target         - lowest safe, non-pre-release version above the installed one
    7. run                    - glue everything together and write the four files in out/
"""
from __future__ import annotations

from datetime import date
from pathlib import Path

PLAN_DATE = date(2026, 12, 1)
SLA_DAYS = {1: 7, 2: 30, 3: 90, 4: 180}

FINDINGS_COLUMNS = ["app", "component", "ecosystem", "installed_version", "advisory_id", "aliases", "cvss_score",
                    "severity_band", "exploitation", "exposure", "criticality", "vex_status", "priority", "ticket_id",
                    "ticket_action", "first_detected", "due_date", "overdue"]
CLOSE_COLUMNS = ["ticket_id", "app", "component", "advisory_id", "reason"]
UPGRADE_COLUMNS = ["app", "component", "ecosystem", "installed_version", "target_version", "advisories_fixed",
                   "highest_priority", "major_upgrade"]


def is_affected(advisory: dict, ecosystem: str, package: str, version: str) -> bool:
    raise NotImplementedError


def exploitation(group_ids: list[str], exploited_rows: list[dict], maturity_rows: list[dict],
                 plan_date: date = PLAN_DATE) -> str:
    """Return "active", "poc" or "none"."""
    raise NotImplementedError


def vex_decision(app: str, ecosystem: str, package: str, version: str, group_ids: list[str],
                 statements: list[dict]) -> str:
    """Return "not_affected", "invalid", "affected", "under_investigation" or "none"."""
    raise NotImplementedError


def priority(exploitation_level: str, exposure: str, band: str, criticality: str) -> int:
    """Return 1, 2, 3 or 4."""
    raise NotImplementedError


def ticket_decision(ticket: dict | None, plan_date: date = PLAN_DATE) -> tuple[str, date | None]:
    """Return (ticket_action, first_detected) for an actionable finding."""
    raise NotImplementedError


def upgrade_target(ecosystem: str, package: str, installed: str, releases: list[str],
                   advisories_for_package: list[dict]) -> str | None:
    raise NotImplementedError


def run(kit: Path, out: Path) -> dict:
    """Read the kit, write out/findings.csv, out/tickets_to_close.csv, out/upgrade_plan.csv
    and out/summary.json. Return the summary dict."""
    raise NotImplementedError("the pipeline is not written yet - start with is_affected")
