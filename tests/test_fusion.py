"""Deterministic unit tests for B2B Buying Signals Fusion & Change Monitor."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src import fusion_engine, mcp_server  # noqa: E402


class TestFusionCore(unittest.TestCase):
    def test_three_layer_tech_stack_convergence_and_dedup(self) -> None:
        unified, layers = fusion_engine.merge_three_layer_tech_stack(
            web_tech=["Next.js", "Stripe", "PostHog"],
            hidden_dns_saas=["Google Workspace / Search Console", "HubSpot", "Stripe", "Vanta"],
            jd_internal_tech=["Python", "Kubernetes", "HubSpot", "Snowflake"],
        )
        self.assertIn("Stripe", unified)
        self.assertIn("HubSpot", unified)
        self.assertIn("Kubernetes", unified)
        self.assertEqual(sorted(layers["Stripe"]), ["DNS", "Web"])
        self.assertEqual(sorted(layers["HubSpot"]), ["DNS", "JD"])
        # Multi-layer confirmed tools should sort first
        self.assertIn(unified[0], ("Stripe", "HubSpot"))

    def test_compound_triggers_lead_grade_and_transparent_breakdown(self) -> None:
        profile = fusion_engine.build_fused_profile(
            account_name="Nova Robotics AI, Inc.",
            domain="novarobotics.ai",
            domain_data={
                "http_status": 200,
                "http_blocked": False,
                "email_provider": "Google Workspace",
                "dmarc_policy": "missing",
                "security_score": 35,
                "hidden_saas": ["HubSpot", "Vanta", "Okta", "OpenAI", "Slack"],
                "web_technologies": ["Next.js", "Stripe"],
                "evidence_snippets": ["DNS[Vanta]: vanta-domain-verification=abc"],
            },
            ats_data={
                "ats_provider": "Ashby",
                "total_open_roles": 18,
                "engineering_roles": 8,
                "ai_ml_roles": 4,
                "sales_gtm_roles": 5,
                "executive_roles": 2,
                "new_roles_last_7d": 4,
                "hired_tech_stack": ["Python", "Kubernetes", "Snowflake", "PyTorch"],
                "hired_tech_stack_summary": "Python (8), Kubernetes (5)",
                "jd_tech_evidence": ["Snowflake: ...Snowflake data pipelines..."],
                "executive_role_links": ["VP of Sales (https://jobs.ashbyhq.com/nova/1)"],
                "error": None,
            },
            sec_data={
                "company_name": "Nova Robotics AI, Inc.",
                "cik": "0002012345",
                "is_operating_startup": True,
                "is_first_time_raiser": True,
                "filing_date": "2026-12-18",
                "amount_sold_usd": 8_500_000.0,
                "total_offering_usd": 12_000_000.0,
                "primary_executive_name": "Elena Park",
                "primary_executive_linkedin_search": "https://www.linkedin.com/search/results/people/?keywords=Elena+Park+Nova+Robotics+AI",
                "sec_xml_url": "https://www.sec.gov/Archives/edgar/data/2012345/000201234526000001/primary_doc.xml",
                "domain_match_confidence": "high",
                "domain_match_evidence": "brand_title_match(+40) | sec_exec_match(+30)",
            },
        )
        self.assertEqual(profile["lead_grade"], "A+")
        self.assertGreaterEqual(profile["composite_intent_score"], 85)
        self.assertEqual(profile["pillars_succeeded"], 3)
        self.assertIn("FRESHLY_FUNDED_AND_HIRING_GTM", profile["compound_triggers"])
        self.assertIn("FUNDED_HIRING_EXEC", profile["compound_triggers"])
        self.assertIn("FUNDED_WITH_SECURITY_GAP", profile["compound_triggers"])
        self.assertIn("ENTERPRISE_STACK_SCALING", profile["compound_triggers"])
        self.assertEqual(
            sum(profile["intent_score_breakdown"].values()),
            profile["composite_intent_score"],
        )
        self.assertTrue(profile["why_now_signals"])
        self.assertTrue(profile["evidence_snippets"])

    def test_fusion_diff_hysteresis_and_degraded_protection(self) -> None:
        p1 = {
            "domain": "acme.ai",
            "account_name": "Acme AI",
            "pillars_succeeded": 2,
            "unified_tech_stack": ["HubSpot", "Python", "Slack"],
            "total_open_roles": 10,
            "executive_roles": 0,
            "compound_triggers": [],
            "composite_intent_score": 50,
            "checked_at_utc": "2026-12-15T00:00:00Z",
        }
        d1, s1 = fusion_engine.apply_fusion_diff(p1, None)
        self.assertEqual(d1["change_status"], "baseline_initialized")
        self.assertFalse(d1["has_changes"])

        # Run 2: Slack missing once (hysteresis retains it), Vanta added, +4 roles
        p2 = dict(p1, unified_tech_stack=["HubSpot", "Python", "Vanta"], total_open_roles=14, composite_intent_score=65)
        d2, s2 = fusion_engine.apply_fusion_diff(p2, s1)
        self.assertEqual(d2["change_status"], "changed")
        self.assertEqual(d2["added_unified_tech"], ["Vanta"])
        self.assertEqual(d2["removed_unified_tech"], [])
        self.assertEqual(d2["open_roles_delta"], 4)

        # Run 3: Slack missing 2nd consecutive time -> confirmed removed!
        d3, s3 = fusion_engine.apply_fusion_diff(p2, s2)
        self.assertEqual(d3["removed_unified_tech"], ["Slack"])

        # Run 4: Degraded run (0 pillars) -> baseline protected!
        p_bad = dict(p2, pillars_succeeded=0, unified_tech_stack=[])
        d4, s4 = fusion_engine.apply_fusion_diff(p_bad, s3)
        self.assertEqual(d4["change_status"], "degraded_skipped")
        self.assertIn("Vanta", s4["unified_tech_stack"])

    def test_mcp_tools_list(self) -> None:
        resp = mcp_server.handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        assert resp is not None
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertEqual(names, ["fuse_b2b_account_signals", "discover_funded_startup_signals"])


if __name__ == "__main__":
    unittest.main()
