"""COV-04: genuine checks only, and API review requires real analysis.

Offline only: evaluate_coverage is exercised directly and a scripted loopback
agent run confirms bookkeeping tools cannot inflate model_directed_checks.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from cyberops.agent.core import (_MODEL_CHECK_TOOLS, _fetched_api_spec,
                                  evaluate_coverage)
from cyberops.agent.lab import LabServer
from cyberops.config import Settings
from cyberops.skills.registry import SkillRegistry

APP_ROOT = Path(__file__).resolve().parents[1]


def tc(cid, name, args):
    return {"tool_calls": [{"id": cid, "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)}}]}


def complete(summary="done"):
    return tc("done", "complete_assessment",
              {"summary": summary, "limitations": [], "reason": "coverage decision"})


def context(messages):
    return json.loads(messages[1]["content"].split("Initial structured context: ", 1)[1])


def homepage_evidence_id(messages):
    return next(x["id"] for x in context(messages)["initial_reconnaissance"]
                if x["tool"] == "http_request")


class ScriptedProvider:
    name = "omniroute-scripted"
    model = "test-model"
    last_served_model = ""

    @property
    def provider_info(self):
        return {"provider": self.name, "model": self.model}

    def __init__(self, script):
        self.script = list(script)
        self.call_count = 0
        self.tool_choices: list[str] = []

    def chat(self, messages, tools=None, tool_choice="auto", timeout=45.0,
             reasoning_effort=None):
        self.call_count += 1
        self.tool_choices.append(tool_choice)
        item = self.script.pop(0)
        if callable(item):
            item = item(messages)
        if isinstance(item, Exception):
            raise item
        return item


class GenuineCheckTests(unittest.TestCase):
    def test_bookkeeping_and_completion_tools_are_not_checks(self):
        for name in ("read_skill_resource", "record_potential_finding",
                     "complete_assessment", "activate_skill"):
            with self.subTest(tool=name):
                self.assertNotIn(name, _MODEL_CHECK_TOOLS)
        for name in ("http_request", "crawl_site", "analyze_security_config",
                     "inspect_openapi", "inspect_tls", "inspect_javascript",
                     "inspect_robots_sitemap", "lookup_dns"):
            self.assertIn(name, _MODEL_CHECK_TOOLS)

    def test_agent_does_not_credit_bookkeeping_toward_model_checks(self):
        script = [
            tc("c1", "activate_skill", {"skill_id": "website-recon", "reason": "recon"}),
            lambda m: tc("c2", "record_potential_finding", {
                "title": "Bookkeeping only", "severity": "Low", "confidence": "low",
                "evidence_ids": [homepage_evidence_id(m)], "skill_id": "website-recon",
                "impact": "None.", "explanation": "Bookkeeping is not a check.",
                "remediation": "N/A", "reason": "record potential finding"}),
            complete(),
        ]
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            settings = Settings.load(root=APP_ROOT)
            settings.project_root = Path(tmp)
            settings.evidence_dir = "data/evidence"
            settings.audit_log = "data/audit.jsonl"
            settings.skills_dir = str(APP_ROOT / "skills")
            registry = SkillRegistry(settings.skills_path())
            registry.discover()
            from cyberops.agent.core import AssessmentAgent
            from cyberops.agent.webtools import AgentBudget
            budget = AgentBudget(max_iterations=10, max_http_requests=50, max_crawl_depth=4,
                                 max_pages=25, max_duration_seconds=120)
            provider = ScriptedProvider(script)
            agent = AssessmentAgent(settings, registry, provider,
                                    progress=lambda _m: None, budget=budget,
                                    provider_verified=True)
            agent._provider_retry_backoff = 0.0
            agent._rate_limit_backoff = 0.0
            report = agent.run(site.url, ["127.0.0.1"], mode="quick",
                               attester="test operator", attested=True,
                               allow_private_lab=True)
        self.assertEqual(report["completion"]["coverage_basis"]["model_actions"], 0)
        self.assertTrue(report["executive_summary"]["agent_completed"])
        # Live planning always uses free choice; "required" is readiness-only.
        self.assertTrue(provider.tool_choices)
        self.assertEqual(set(provider.tool_choices), {"auto"})


class ApiReviewCoverageTests(unittest.TestCase):
    @staticmethod
    def _verdict(**overrides):
        kwargs = dict(mode="comprehensive", https=True, pages_fetched=3,
                      http_requests_used=6, iterations_used=10,
                      checks={"http_request", "crawl_site", "inspect_robots_sitemap",
                              "inspect_tls", "analyze_security_config"},
                      model_actions=3, candidate_pages=2, scripts=0, api_routes=0,
                      skills_activated=4, elapsed_seconds=5.0, model_justification=True,
                      provider_failure=False, audit_failure=False)
        kwargs.update(overrides)
        return evaluate_coverage(**kwargs)

    def test_plain_http_fetch_of_spec_is_detected(self):
        item = {"tool": "http_request", "url": "https://example.test/openapi.json",
                "data": {"status": 200, "content_type": "application/json"}}
        self.assertTrue(_fetched_api_spec(item))
        self.assertFalse(_fetched_api_spec({**item, "data": {**item["data"], "status": 404}}))
        self.assertFalse(_fetched_api_spec({**item, "url": "https://example.test/about"}))
        self.assertFalse(_fetched_api_spec({**item, "tool": "inspect_openapi"}))

    def test_fetched_spec_requires_api_review_but_does_not_satisfy_it(self):
        verdict = self._verdict(api_spec_detected=True, api_spec_analyzed=False)
        expectation = next(x for x in verdict["expectations"] if x["id"] == "api_review")
        self.assertTrue(expectation["required"])
        self.assertFalse(expectation["satisfied"])
        self.assertIn("api_review", verdict["unmet"])
        self.assertNotEqual(verdict["status"], "complete")

    def test_actual_analysis_satisfies_api_review(self):
        verdict = self._verdict(api_spec_detected=True, api_spec_analyzed=True,
                                api_routes=2,
                                checks={"http_request", "crawl_site", "inspect_robots_sitemap",
                                        "inspect_tls", "analyze_security_config",
                                        "inspect_openapi"})
        expectation = next(x for x in verdict["expectations"] if x["id"] == "api_review")
        self.assertTrue(expectation["satisfied"])
        self.assertEqual(verdict["unmet"], [])
        self.assertEqual(verdict["status"], "complete")

    def test_standard_and_quick_modes_keep_existing_semantics(self):
        standard = self._verdict(mode="standard", model_actions=1,
                                 api_spec_detected=True, api_spec_analyzed=False)
        expectation = next(x for x in standard["expectations"] if x["id"] == "api_review")
        self.assertFalse(expectation["required"])
        quick = self._verdict(mode="quick", model_actions=0,
                              api_spec_detected=True, api_spec_analyzed=False)
        self.assertFalse(any(x["id"] == "api_review" for x in quick["expectations"]))


if __name__ == "__main__":
    unittest.main()
