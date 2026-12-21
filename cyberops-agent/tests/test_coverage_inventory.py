"""COV-01 coverage-aware completion and DISC-01 URL inventory regressions.

Offline only: the loopback LabServer and scripted providers stand in for the
target and the model. No external target or provider is contacted.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cyberops.agent.core import AssessmentAgent, _build_url_inventory, evaluate_coverage
from cyberops.agent.lab import LabServer
from cyberops.agent.webtools import AgentBudget, WebTarget, WebsiteTools
from cyberops.config import Settings
from cyberops.errors import ProviderError
from cyberops.skills.registry import SkillRegistry

APP_ROOT = Path(__file__).resolve().parents[1]


def tc(cid, name, args):
    return {"tool_calls": [{"id": cid, "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)}}]}


def complete(summary="done", limitations=None):
    return tc("done", "complete_assessment",
              {"summary": summary, "limitations": limitations or [],
               "reason": "coverage decision"})


def context(messages):
    return json.loads(messages[1]["content"].split("Initial structured context: ", 1)[1])


def target_url(messages):
    return context(messages)["target"]["url"]


def homepage_evidence_id(messages):
    return next(x["id"] for x in context(messages)["initial_reconnaissance"]
                if x["tool"] == "http_request")


def first_script_url(messages):
    for message in reversed(messages):
        if message.get("role") != "tool":
            continue
        try:
            data = json.loads(message.get("content") or "{}")
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        for page in data.get("pages", []):
            if isinstance(page, dict) and page.get("script_urls"):
                return page["script_urls"][0]
    raise AssertionError("no script URL appeared in tool results")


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

    def chat(self, messages, tools=None, tool_choice="auto", timeout=45.0):
        self.call_count += 1
        item = self.script.pop(0)
        if callable(item):
            item = item(messages)
        if isinstance(item, Exception):
            raise item
        return item


def build_agent(tmp, provider, *, iterations=20, pages=50, requests=100, duration=300):
    settings = Settings.load(root=APP_ROOT)
    settings.project_root = Path(tmp)
    settings.evidence_dir = "data/evidence"
    settings.audit_log = "data/audit.jsonl"
    settings.skills_dir = str(APP_ROOT / "skills")
    registry = SkillRegistry(settings.skills_path())
    registry.discover()
    progress = []
    budget = AgentBudget(max_iterations=iterations, max_http_requests=requests,
                         max_crawl_depth=4, max_pages=pages,
                         max_duration_seconds=duration)
    agent = AssessmentAgent(settings, registry, provider, progress=progress.append,
                            budget=budget, provider_verified=True)
    agent._provider_retry_backoff = 0.0
    agent._rate_limit_backoff = 0.0
    return agent, progress


def run_agent(script, site_url, tmp, *, mode="comprehensive", **kwargs):
    provider = ScriptedProvider(script)
    agent, progress = build_agent(tmp, provider, **kwargs)
    report = agent.run(site_url, ["127.0.0.1"], mode=mode,
                       attester="test operator", attested=True,
                       allow_private_lab=True)
    return agent, provider, progress, report


class CoverageCompletionTests(unittest.TestCase):
    def test_comprehensive_minimal_completion_is_not_coverage_complete(self):
        """Acceptance criterion: 1 page / 50 budget / 5 turns is not complete.

        COV-03: the completion gate refuses premature completion, allows one
        corrective retry, and then stops honestly as coverage_incomplete.
        """
        script = [
            tc("c1", "activate_skill", {"skill_id": "website-recon", "reason": "recon"}),
            lambda m: tc("c2", "http_request", {"url": target_url(m), "reason": "refresh homepage"}),
            tc("c3", "activate_skill", {"skill_id": "http-security-analysis", "reason": "headers"}),
            lambda m: tc("c4", "analyze_security_config",
                         {"evidence_id": homepage_evidence_id(m), "reason": "deterministic analysis"}),
            complete("Only the homepage was fetched; no further checks were justified."),
            complete("Only the homepage was fetched; no further checks were justified."),
        ]
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, provider, _p, report = run_agent(script, site.url, tmp)
            markdown = Path(report["report_paths"]["markdown"]).read_text()
            html_report = Path(report["report_paths"]["html"]).read_text()

        self.assertFalse(report["executive_summary"]["agent_completed"])
        self.assertEqual(report["completion"]["reason"], "coverage_incomplete")
        self.assertEqual(provider.call_count, 6)
        self.assertEqual(report["completion"]["coverage_refusals"], 2)
        self.assertEqual(len(report["completion"]["coverage_refusal_events"]), 2)
        self.assertFalse(report["completion"]["coverage_completed"])
        self.assertFalse(report["executive_summary"]["coverage_completed"])
        self.assertNotEqual(report["completion"]["coverage_status"], "complete")
        self.assertIn("page_breadth", report["completion"]["coverage_unmet"])
        self.assertGreater(report["completion"]["budget_usage"]["pages_remaining"], 0)
        self.assertEqual(report["completion"]["completion_message"],
                         "Only the homepage was fetched; no further checks were justified.")
        self.assertTrue(report["completion"]["model_justification_provided"])
        self.assertTrue(any("Completion was refused" in x
                            for x in report["unsupported_checks"]))
        for text, reason in ((markdown, "coverage\\_incomplete"), (html_report, "coverage_incomplete")):
            self.assertIn(report["completion"]["coverage_status"], text)
            self.assertIn(reason, text)
        self.assertIn("Verified fetched pages", markdown)
        self.assertIn("Discovered links (not fetched)", markdown)
        self.assertIn("Unverified JavaScript references", markdown)
        self.assertIn("Verified fetched pages", html_report)
        self.assertIn("Discovered links (not fetched)", html_report)
        homepage = next(x for x in report["attack_surface"]["url_inventory"]["verified_fetched"]
                        if x["url"].startswith("https://127.0.0.1"))
        self.assertEqual(homepage["http_status"], 200)
        self.assertTrue(homepage["evidence_ids"])
        self.assertTrue(report["attack_surface"]["url_inventory"]["discovered_links"])

    def test_refused_completion_then_remediation_is_accepted(self):
        observed = {}

        def after_refusal(messages):
            last = next(m for m in reversed(messages) if m.get("role") == "tool")
            observed["refusal_result"] = json.loads(last["content"])
            return tc("c2", "activate_skill", {"skill_id": "website-recon", "reason": "recon"})

        script = [
            complete("Premature completion before model-directed checks."),
            after_refusal,
            lambda m: tc("c3", "crawl_site", {"start_url": target_url(m), "max_depth": 2,
                                              "max_pages": 10, "reason": "follow same-origin links"}),
            tc("c4", "activate_skill", {"skill_id": "http-security-analysis", "reason": "headers"}),
            lambda m: tc("c5", "analyze_security_config",
                         {"evidence_id": homepage_evidence_id(m), "reason": "deterministic analysis"}),
            tc("c6", "activate_skill", {"skill_id": "client-side-security-review", "reason": "scripts"}),
            lambda m: tc("c7", "inspect_javascript",
                         {"url": first_script_url(m), "reason": "static script review"}),
            tc("c8", "activate_skill", {"skill_id": "api-security-review", "reason": "API docs"}),
            tc("c9", "inspect_openapi", {"reason": "analyse the discovered OpenAPI document"}),
            complete("Remediated missing coverage and completed."),
        ]
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, provider, _prog, report = run_agent(script, site.url, tmp)

        refusal = observed["refusal_result"]
        self.assertTrue(refusal.get("completion_refused"))
        self.assertEqual(refusal.get("error", {}).get("type"), "coverage_incomplete")
        self.assertIn("page_breadth", refusal["error"]["message"])
        self.assertIn("crawl_site", refusal["error"]["message"])
        self.assertTrue(refusal.get("coverage_unmet"))
        self.assertTrue(report["executive_summary"]["agent_completed"])
        self.assertEqual(report["completion"]["reason"], "model_completed")
        self.assertEqual(report["completion"]["coverage_refusals"], 1)
        self.assertEqual(report["completion"]["coverage_status"], "complete")
        self.assertTrue(report["completion"]["coverage_completed"])
        self.assertEqual(report["completion"]["coverage_unmet"], [])
        self.assertEqual(provider.call_count, 10)

    def test_standard_mode_also_enforces_coverage_completion(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, provider, _prog, report = run_agent(
                [complete(), complete()], site.url, tmp, mode="standard")
        self.assertFalse(report["executive_summary"]["agent_completed"])
        self.assertEqual(report["completion"]["reason"], "coverage_incomplete")
        self.assertEqual(report["completion"]["coverage_refusals"], 2)
        self.assertEqual(provider.call_count, 2)
        self.assertFalse(report["completion"]["coverage_completed"])


    def test_comprehensive_meaningful_coverage_is_complete(self):
        script = [
            tc("c1", "activate_skill", {"skill_id": "website-recon", "reason": "recon"}),
            lambda m: tc("c2", "crawl_site", {"start_url": target_url(m), "max_depth": 2,
                                             "max_pages": 10, "reason": "follow same-origin links"}),
            tc("c3", "activate_skill", {"skill_id": "http-security-analysis", "reason": "headers"}),
            lambda m: tc("c4", "analyze_security_config",
                         {"evidence_id": homepage_evidence_id(m), "reason": "deterministic analysis"}),
            tc("c5", "activate_skill", {"skill_id": "client-side-security-review", "reason": "scripts"}),
            lambda m: tc("c6", "inspect_javascript",
                         {"url": first_script_url(m), "reason": "static script review"}),
            tc("c7", "activate_skill", {"skill_id": "api-security-review", "reason": "API docs"}),
            tc("c8", "inspect_openapi", {"reason": "analyse the discovered OpenAPI document"}),
            complete("Crawled multiple pages, analysed headers, a script, and API docs."),
        ]
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, _p, _prog, report = run_agent(script, site.url, tmp)

        self.assertTrue(report["executive_summary"]["agent_completed"])
        self.assertEqual(report["completion"]["coverage_status"], "complete")
        self.assertTrue(report["completion"]["coverage_completed"])
        self.assertEqual(report["completion"]["coverage_unmet"], [])
        self.assertGreaterEqual(report["coverage"]["pages_fetched"], 3)

    def test_iteration_budget_exhaustion_is_recorded(self):
        script = [tc(f"c{i}", "activate_skill", {"skill_id": "website-recon", "reason": "loop"})
                  for i in range(3)]
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, provider, _p, report = run_agent(script, site.url, tmp, iterations=2)
        self.assertEqual(provider.call_count, 2)
        self.assertFalse(report["executive_summary"]["agent_completed"])
        self.assertEqual(report["completion"]["reason"], "iteration_budget_exhausted")
        self.assertFalse(report["completion"]["coverage_completed"])

    def test_provider_failure_is_inconclusive(self):
        failure = ProviderError("HTTP 400: OmniRoute returned HTTP 400", status=400,
                                category="http_error")
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, _p, _prog, report = run_agent([failure], site.url, tmp)
        self.assertFalse(report["executive_summary"]["agent_completed"])
        self.assertEqual(report["completion"]["reason"], "provider_failure")
        self.assertEqual(report["completion"]["coverage_status"], "inconclusive")
        self.assertFalse(report["completion"]["coverage_completed"])
        self.assertIsNotNone(report["provider_failure"])

    def test_no_tool_call_termination_is_recorded(self):
        # COV-02: one corrective turn is attempted; a second text-only
        # response stops safely with no_tool_call_after_correction.
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, provider, _p, report = run_agent(
                [{"content": "I think we are done."}, {"content": "Still just text."}], site.url, tmp)
        self.assertEqual(provider.call_count, 2)
        self.assertFalse(report["executive_summary"]["agent_completed"])
        self.assertEqual(report["completion"]["reason"], "no_tool_call_after_correction")
        self.assertEqual(report["completion"]["completion_message"], "")
        self.assertFalse(report["completion"]["model_justification_provided"])
        self.assertEqual(len(report["model_response_events"]), 2)

    def test_early_completion_justification_is_preserved_but_not_trusted(self):
        summary = "The target is a single static page; no further checks are justified."
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, _p, _prog, report = run_agent(
                [complete(summary), complete(summary)], site.url, tmp)
        self.assertFalse(report["executive_summary"]["agent_completed"])
        self.assertEqual(report["completion"]["reason"], "coverage_incomplete")
        self.assertEqual(report["completion"]["coverage_refusals"], 2)
        self.assertEqual(len(report["completion"]["coverage_refusal_events"]), 2)
        self.assertEqual(report["completion"]["completion_message"], summary)
        self.assertEqual(report["agent_summary"]["text"], summary)
        self.assertTrue(report["completion"]["model_justification_provided"])
        # The model's justification is recorded, but does not make coverage complete.
        self.assertNotEqual(report["completion"]["coverage_status"], "complete")
        self.assertFalse(report["completion"]["coverage_completed"])

    def test_quick_mode_minimal_run_keeps_existing_behavior(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, _p, _prog, report = run_agent([complete()], site.url, tmp, mode="quick",
                                              iterations=7, pages=8, requests=20, duration=90)
        self.assertTrue(report["executive_summary"]["agent_completed"])
        self.assertEqual(report["completion"]["coverage_status"], "complete")
        self.assertTrue(report["completion"]["coverage_completed"])

    def test_coverage_evaluator_is_conservative_without_evidence(self):
        verdict = evaluate_coverage(
            mode="comprehensive", https=True, pages_fetched=0, http_requests_used=0,
            iterations_used=0, checks=set(), model_actions=0, candidate_pages=0,
            scripts=0, api_routes=0, skills_activated=0, elapsed_seconds=0.0,
            model_justification=False, provider_failure=False, audit_failure=False)
        self.assertNotEqual(verdict["status"], "complete")
        self.assertFalse(verdict["completed"])


class UrlInventoryTests(unittest.TestCase):
    def test_categories_dedupe_and_keep_provenance(self):
        page_map = {"https://example.test/": {
            "url": "https://example.test/", "evidence_id": "obs-0003", "status": 200,
            "content_type": "text/html",
            "links": ["https://example.test/simple", "https://example.test/assets/app.css"]}}
        observations = [
            {"id": "obs-0003", "tool": "http_request", "url": "https://example.test/", "data": {}},
            {"id": "obs-0004", "tool": "inspect_robots_sitemap",
             "url": "https://example.test/robots.txt",
             "data": {"sitemaps": ["https://example.test/sitemap.xml"]}},
            {"id": "obs-0005", "tool": "inspect_robots_sitemap",
             "url": "https://example.test/sitemap.xml",
             "data": {"locations": ["https://example.test/sitemap.xml",
                                    "https://example.test/about"]}},
            {"id": "obs-0006", "tool": "inspect_javascript",
             "url": "https://example.test/assets/app.js",
             "data": {"same_origin_route_references": [
                 "https://example.test/$", "https://example.test/simple",
                 "https://example.test/contact"]}},
            {"id": "obs-0007", "tool": "crawl_site", "url": "https://example.test/",
             "data": {"routes_discovered": ["https://example.test/",
                                            "https://example.test/about"]}},
        ]
        inventory = _build_url_inventory(page_map, observations)
        seen = [entry["url"] for entries in inventory.values() for entry in entries]
        self.assertEqual(len(seen), len(set(seen)), "each URL must appear exactly once")
        self.assertEqual([x["url"] for x in inventory["verified_fetched"]],
                         ["https://example.test/"])
        self.assertTrue(all(x["verified"] for x in inventory["verified_fetched"]))
        self.assertFalse(any(x["verified"] for key, values in inventory.items()
                             if key != "verified_fetched" for x in values))
        discovered = {x["url"]: x for x in inventory["discovered_links"]}
        self.assertEqual(set(discovered["https://example.test/simple"]["sources"]),
                         {"html", "javascript"})
        self.assertEqual(discovered["https://example.test/about"]["category"],
                         "discovered_links")
        self.assertEqual(set(discovered["https://example.test/about"]["sources"]),
                         {"sitemap.xml", "crawl"})
        self.assertIn("https://example.test/assets/app.css", discovered)
        sitemap = {x["url"]: x for x in inventory["sitemap_urls"]}
        self.assertEqual(set(sitemap["https://example.test/sitemap.xml"]["sources"]),
                         {"robots.txt", "sitemap.xml"})
        unverified = {x["url"] for x in inventory["unverified_references"]}
        self.assertEqual(unverified, {"https://example.test/$", "https://example.test/contact"})


class JavaScriptCandidateTests(unittest.TestCase):
    JS = r"""
const patterns = ["/$", "/*", "/([^\\/]*)", "/([^\\/]+)", "/g,"];
const routes = ["/simple", "/assets/app.js", "https://example.test/about"];
const external = ["https://evil.example/x"];
"""

    def test_regex_fragments_rejected_valid_candidates_kept_unverified(self):
        target = WebTarget("https://example.test/", "https", "example.test", 443, "/")
        tools = WebsiteTools(target, {"example.test"}, AgentBudget(max_duration_seconds=30))
        response = {"status": 200, "url": "https://example.test/assets/app.js",
                    "content_type": "application/javascript",
                    "body_bytes": len(self.JS), "body_capped": False,
                    "body": self.JS.encode()}
        with patch.object(WebsiteTools, "_fetch", return_value=response):
            result = tools.inspect_javascript("https://example.test/assets/app.js")
        routes = set(result["same_origin_route_references"])
        self.assertIn("https://example.test/simple", routes)
        self.assertIn("https://example.test/assets/app.js", routes)
        self.assertIn("https://example.test/about", routes)
        for rejected in ("https://example.test/$", "https://example.test/*",
                         "https://example.test/g,"):
            self.assertNotIn(rejected, routes)
        self.assertFalse(any("([^" in route for route in routes))
        self.assertNotIn("https://evil.example/x", routes)
        self.assertEqual(result["rejected_route_candidates"], 5)
        self.assertEqual(tools.observations[-1]["tool"], "inspect_javascript")


if __name__ == "__main__":
    unittest.main()
