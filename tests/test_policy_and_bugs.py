"""Additional unit tests covering the 4 starter bugs and all VULN-POLICY tables."""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from vulntriage import cvss, feeds, pipeline, purl, sbom, versions

PLAN = date(2026, 12, 1)


class StarterBugRegressions(unittest.TestCase):
    def test_bug1_cvss_roundup_spec(self):
        # CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H -> raw ~8.97 -> Roundup 9.0
        self.assertEqual(cvss.base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H"), 9.0)

    def test_bug2_purl_strips_qualifiers_and_decodes_version(self):
        p = purl.parse_purl("pkg:osdeb/osbase/lumssh-client@1%3A8.4p1-5?arch=amd64&distro=bookworm")
        self.assertEqual(p["version"], "1:8.4p1-5")
        self.assertEqual(purl.package_name(p), "lumssh-client")

    def test_bug3_semver_numeric_prerelease_comparison(self):
        self.assertEqual(versions.semver_compare("3.0.0-beta.10", "3.0.0-beta.9"), 1)
        self.assertEqual(versions.semver_compare("3.0.0-beta.2", "3.0.0-beta.11"), -1)

    def test_bug4_sbom_reads_nested_components(self):
        doc = {
            "metadata": {"component": {"name": "demo-app"}},
            "components": [
                {
                    "name": "parent-pkg",
                    "version": "1.0.0",
                    "purl": "pkg:jsreg/parent-pkg@1.0.0",
                    "components": [
                        {
                            "name": "child-pkg",
                            "version": "2.0.0",
                            "purl": "pkg:jsreg/child-pkg@2.0.0",
                            "components": [
                                {
                                    "name": "grandchild-pkg",
                                    "version": "3.0.0",
                                    "purl": "pkg:jsreg/grandchild-pkg@3.0.0",
                                }
                            ],
                        }
                    ],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "demo.cdx.json"
            p.write_text(json.dumps(doc), encoding="utf-8")
            app, comps = sbom.load_components(p)
        self.assertEqual(app, "demo-app")
        self.assertEqual(len(comps), 3)
        self.assertEqual([c["name"] for c in comps], ["parent-pkg", "child-pkg", "grandchild-pkg"])


class VersionAndFeedHelpers(unittest.TestCase):
    def test_pyreg_name_normalisation(self):
        self.assertEqual(versions.normalise_name("pyreg", "Rin_Socket.Utils"), "rin-socket-utils")
        self.assertEqual(versions.normalise_name("pyreg", "Foo--Bar__Baz"), "foo-bar-baz")

    def test_is_prerelease_pyreg_and_osdeb(self):
        self.assertTrue(versions.is_prerelease("pyreg", "2.0rc1"))
        self.assertTrue(versions.is_prerelease("pyreg", "2.0.dev3"))
        self.assertFalse(versions.is_prerelease("pyreg", "2.0.post1"))
        self.assertTrue(versions.is_prerelease("osdeb", "2.6.0~rc1-1"))
        self.assertFalse(versions.is_prerelease("osdeb", "2.6.0-1+deb12u1"))

    def test_alias_groups_chain_and_primary_selection(self):
        advs = [
            {"id": "SEC-2026-010", "aliases": ["OPA-2026-0050"]},
            {"id": "OPA-2026-0050", "aliases": ["CVE-2026-9999"]},
            {"id": "SEC-2026-020", "aliases": ["SEC-2026-015"]},
        ]
        groups = feeds.alias_groups(advs)
        self.assertIn("OPA-2026-0050", groups)
        self.assertEqual(groups["OPA-2026-0050"], ["CVE-2026-9999", "OPA-2026-0050", "SEC-2026-010"])
        self.assertIn("SEC-2026-015", groups)
        self.assertEqual(groups["SEC-2026-015"], ["SEC-2026-015", "SEC-2026-020"])


class PolicyTables(unittest.TestCase):
    def test_is_affected_fixed_and_last_affected_ranges(self):
        adv = {
            "ecosystem": "jsreg",
            "package": "demo-lib",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.5.0", "last_affected": None}],
            "versions": [],
        }
        self.assertTrue(pipeline.is_affected(adv, "jsreg", "demo-lib", "1.0.0"))
        self.assertTrue(pipeline.is_affected(adv, "jsreg", "demo-lib", "1.4.9"))
        self.assertFalse(pipeline.is_affected(adv, "jsreg", "demo-lib", "1.5.0"))
        self.assertFalse(pipeline.is_affected(adv, "jsreg", "demo-lib", "0.9.9"))

    def test_is_affected_last_affected_inclusive_and_exact_versions(self):
        adv = {
            "ecosystem": "pyreg",
            "package": "My_Pkg",
            "ranges": [{"introduced": "2.0", "fixed": None, "last_affected": "2.3.0"}],
            "versions": ["1.2.0"],
        }
        self.assertTrue(pipeline.is_affected(adv, "pyreg", "my-pkg", "2.3.0"))
        self.assertFalse(pipeline.is_affected(adv, "pyreg", "my-pkg", "2.3.1"))
        self.assertTrue(pipeline.is_affected(adv, "pyreg", "my-pkg", "1.2"))

    def test_exploitation_active_date_cutoff_and_poc(self):
        exploited = [
            {"advisory_id": "OPA-1", "date_added": "2026-12-01"},
            {"advisory_id": "OPA-2", "date_added": "2026-12-05"},  # after plan date
        ]
        maturity = [{"advisory_id": "SEC-2", "maturity": "poc"}]
        self.assertEqual(pipeline.exploitation(["OPA-1", "SEC-1"], exploited, maturity, PLAN), "active")
        self.assertEqual(pipeline.exploitation(["OPA-2", "SEC-2"], exploited, maturity, PLAN), "poc")
        self.assertEqual(pipeline.exploitation(["OPA-3"], exploited, maturity, PLAN), "none")

    def test_vex_valid_not_affected_via_alias(self):
        stmts = [
            {
                "vulnerability": {"name": "SEC-99"},
                "products": [{"@id": "app:booking-web", "subcomponents": [{"@id": "pkg:jsreg/foo@1.2.0"}]}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
            }
        ]
        res = pipeline.vex_decision("booking-web", "jsreg", "foo", "1.2.0", ["OPA-99", "SEC-99"], stmts)
        self.assertEqual(res, "not_affected")

    def test_vex_invalid_missing_justification_and_version_mismatch(self):
        stmts = [
            {
                "vulnerability": {"name": "OPA-10"},
                "products": [{"@id": "app:booking-web", "subcomponents": [{"@id": "pkg:jsreg/foo@1.2.0"}]}],
                "status": "not_affected",
                "justification": "",
            }
        ]
        self.assertEqual(pipeline.vex_decision("booking-web", "jsreg", "foo", "1.2.0", ["OPA-10"], stmts), "invalid")
        self.assertEqual(pipeline.vex_decision("booking-web", "jsreg", "foo", "1.2.1", ["OPA-10"], stmts), "none")

    def test_priority_rules_and_mission_critical_bump(self):
        self.assertEqual(pipeline.priority("active", "internet", "low", "standard"), 1)
        self.assertEqual(pipeline.priority("active", "internal", "critical", "standard"), 1)
        self.assertEqual(pipeline.priority("active", "internal", "medium", "standard"), 2)
        self.assertEqual(pipeline.priority("poc", "internet", "high", "standard"), 2)
        self.assertEqual(pipeline.priority("none", "internal", "high", "standard"), 3)
        self.assertEqual(pipeline.priority("none", "internal", "high", "mission-critical"), 2)
        self.assertEqual(pipeline.priority("none", "internal", "low", "standard"), 4)
        self.assertEqual(pipeline.priority("none", "internal", "low", "mission-critical"), 3)

    def test_ticket_decision_new_existing_reopen(self):
        self.assertEqual(pipeline.ticket_decision(None, PLAN), ("NEW", PLAN))
        self.assertEqual(
            pipeline.ticket_decision({"status": "open", "opened_on": "2026-10-12"}, PLAN),
            ("EXISTING", date(2026, 10, 12)),
        )
        self.assertEqual(
            pipeline.ticket_decision({"status": "fixed", "opened_on": "2026-09-01"}, PLAN),
            ("REOPEN", PLAN),
        )

    def test_ticket_decision_exceptions_active_and_expired(self):
        self.assertEqual(
            pipeline.ticket_decision(
                {"status": "risk_accepted", "opened_on": "2026-10-01", "exception_until": "2026-12-01"}, PLAN
            ),
            ("EXCEPTION_ACTIVE", date(2026, 10, 1)),
        )
        self.assertEqual(
            pipeline.ticket_decision(
                {"status": "risk_accepted", "opened_on": "2026-10-01", "exception_until": "2026-11-30"}, PLAN
            ),
            ("EXCEPTION_EXPIRED", PLAN),
        )

    def test_upgrade_target_skips_prerelease_and_vulnerable_releases(self):
        advs = [
            {
                "ecosystem": "jsreg",
                "package": "demo",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0", "last_affected": None}],
                "versions": ["1.3.0"],  # 1.3.0 also affected by another advisory
            }
        ]
        releases = ["1.1.0", "1.2.0", "1.3.0", "1.4.0-rc.1", "1.4.0", "2.0.0"]
        self.assertEqual(pipeline.upgrade_target("jsreg", "demo", "1.1.0", releases, advs), "1.4.0")

    def test_upgrade_target_returns_none_when_no_safe_release(self):
        advs = [
            {
                "ecosystem": "jsreg",
                "package": "demo",
                "ranges": [{"introduced": "0", "fixed": None, "last_affected": None}],
                "versions": [],
            }
        ]
        self.assertIsNone(pipeline.upgrade_target("jsreg", "demo", "1.0.0", ["1.1.0", "2.0.0"], advs))

    def test_major_upgrade_detection_all_ecosystems(self):
        self.assertTrue(pipeline._is_major_upgrade("jsreg", "1.9.0", "2.0.0"))
        self.assertFalse(pipeline._is_major_upgrade("jsreg", "1.9.0", "1.10.0"))
        self.assertTrue(pipeline._is_major_upgrade("pyreg", "1.2", "2.0"))
        self.assertTrue(pipeline._is_major_upgrade("osdeb", "2.6.0-1", "1:2.4.1-3"))
        self.assertFalse(pipeline._is_major_upgrade("osdeb", "1:8.4p1-5", "1:8.4p1-6"))

    def test_load_sec_merges_multiple_ranges(self):
        csv_text = (
            "bulletin_id,aliases,ecosystem,package,introduced,fixed,last_affected,cvss_vector,published,status,title\n"
            "SEC-1,OPA-1,jsreg,foo,1.0.0,1.2.0,,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H,2026-01-01,active,t1\n"
            "SEC-1,,jsreg,foo,2.0.0,2.1.0,,,2026-01-01,active,t1\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sec.csv"
            p.write_text(csv_text, encoding="utf-8")
            recs = feeds.load_sec(p)
        self.assertEqual(len(recs), 1)
        self.assertEqual(len(recs[0]["ranges"]), 2)
        self.assertEqual(recs[0]["aliases"], ["OPA-1"])

    def test_end_to_end_component_count_is_315(self):
        kit = Path(".")
        if (kit / "assets.csv").exists():
            with tempfile.TemporaryDirectory() as tmp:
                summary = pipeline.run(kit, Path(tmp))
                self.assertEqual(summary["components_total"], 315)