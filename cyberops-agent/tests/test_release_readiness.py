"""Release-readiness regression tests (Phase 2A-2E audit findings).

Offline only: the loopback LabServer, scripted fake providers, and fake
fetchers/DNS executors stand in for target and model. No external target,
DNS resolver, or OmniRoute deployment is contacted.
"""

from __future__ import annotations

import io
import json
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cyberops.agent import cli as agent_cli
from cyberops.agent import webtools as webtools_module
from cyberops.agent.core import (AssessmentAgent, _associate_overlapping_interpretations,
                                 _build_url_inventory, evaluate_coverage)
from cyberops.agent.lab import LabServer
from cyberops.agent.webtools import (AgentBudget, WebTarget, WebsiteTools,
                                     _PageParser, _organizational_domain)
from cyberops.config import Settings
from cyberops.errors import ToolError, ValidationError
from cyberops.skills.registry import SkillRegistry
from cyberops.tools.catalogues import http_catalogue, tls_catalogue

APP_ROOT = Path(__file__).resolve().parents[1]


def tc(cid, name, args):
    return {"tool_calls": [{"id": cid, "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)}}]}


def complete(summary="done", limitations=None):
    return tc("done", "complete_assessment",
              {"summary": summary, "limitations": limitations or [], "reason": "coverage decision"})


def context(messages):
    return json.loads(messages[1]["content"].split("Initial structured context: ", 1)[1])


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
        self.saw_correction = False

    def chat(self, messages, tools=None, tool_choice="auto", timeout=45.0):
        self.call_count += 1
        if any("no valid tool call" in str(m.get("content", "")) for m in messages):
            self.saw_correction = True
        item = self.script.pop(0)
        if callable(item):
            item = item(messages)
        if isinstance(item, Exception):
            raise item
        return item


def build_agent(tmp, provider, *, iterations=20, pages=50, requests=100,
                duration=300, redaction_terms=()):
    settings = Settings.load(root=APP_ROOT)
    settings.project_root = Path(tmp)
    settings.evidence_dir = "data/evidence"
    settings.audit_log = "data/audit.jsonl"
    settings.skills_dir = str(APP_ROOT / "skills")
    settings.redaction_terms = list(redaction_terms)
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


def homepage_id(messages):
    return next(x["id"] for x in context(messages)["initial_reconnaissance"]
                if x["tool"] == "http_request")


def target_url(messages):
    return context(messages)["target"]["url"]


def first_script_url(messages):
    for message in reversed(messages):
        if message.get("role") != "tool":
            continue
        try:
            data = json.loads(message.get("content") or "{}")
        except ValueError:
            continue
        if isinstance(data, dict):
            for page in data.get("pages", []):
                if isinstance(page, dict) and page.get("script_urls"):
                    return page["script_urls"][0]
    raise AssertionError("no script URL in tool results")


class ProvenanceAndReportParityTests(unittest.TestCase):
    """PROV-01, CHK-01, REP-01: one comprehensive run exercising a failed
    model-directed check, deterministic catalogue findings at bootstrap,
    and a genuine model interpretation."""

    def _script(self):
        return [
            tc("c1", "activate_skill", {"skill_id": "website-recon", "reason": "recon"}),
            lambda m: tc("c2", "crawl_site", {"start_url": target_url(m), "max_depth": 2,
                                              "max_pages": 10, "reason": "follow links"}),
            tc("c3", "activate_skill", {"skill_id": "http-security-analysis", "reason": "headers"}),
            tc("c4", "analyze_security_config", {"evidence_id": "obs-9999", "reason": "bogus id fails"}),
            lambda m: tc("c5", "analyze_security_config",
                         {"evidence_id": homepage_id(m), "reason": "real analysis"}),
            tc("c6", "activate_skill", {"skill_id": "client-side-security-review", "reason": "scripts"}),
            lambda m: tc("c7", "inspect_javascript",
                         {"url": first_script_url(m), "reason": "static script review"}),
            lambda m: tc("c8", "record_potential_finding", {
                "title": "Session cookie interpretation", "severity": "Medium",
                "confidence": "medium", "evidence_ids": [homepage_id(m)],
                "skill_id": "website-recon",
                "impact": "Potential session exposure if attributes are missing.",
                "explanation": "Observed cookie attributes merit follow-up.",
                "remediation": "Tighten cookie attributes.", "reason": "interpret observed evidence"}),
            # COV-04: the crawl discovers the lab's OpenAPI document, so
            # comprehensive mode requires an actual API review.
            tc("c9", "activate_skill", {"skill_id": "api-security-review", "reason": "API docs"}),
            tc("c10", "inspect_openapi", {"reason": "analyse the discovered OpenAPI document"}),
            complete("Bounded read-only checks completed."),
        ]

    def test_provenance_checks_and_report_parity(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, _p, _prog, report = run_agent(self._script(), site.url, tmp)
            markdown = Path(report["report_paths"]["markdown"]).read_text()
            html_text = Path(report["report_paths"]["html"]).read_text()

        # PROV-01: deterministic TLS bootstrap findings never claim the
        # tls skill was activated (it never was in this run).
        tls_findings = [f for f in report["findings"] if f.get("owning_skill") == "tls-security-analysis"]
        self.assertTrue(tls_findings)
        for finding in tls_findings:
            self.assertEqual(finding["origin"], "deterministic_catalogue")
            self.assertEqual(finding["skill"], "tls-security-analysis")  # legacy mirror
            self.assertFalse(finding["skill_activated"])
        model_findings = [f for f in report["findings"] if f.get("origin") == "model_interpretation"]
        self.assertEqual(len(model_findings), 1)
        self.assertTrue(model_findings[0]["skill_activated"])
        self.assertEqual(model_findings[0]["owning_skill"], "website-recon")
        activated_ids = {x["id"] for x in report["skills_activated"]}
        self.assertNotIn("tls-security-analysis", activated_ids)

        # CHK-01: bootstrap vs model-directed distinguishable; failure kept.
        checks = report["checks_executed"]
        for entry in checks:
            self.assertIn(entry["source"], ("bootstrap", "model_directed"))
            self.assertIn(entry["outcome"], ("attempted", "success", "failed", "skipped"))
            self.assertIn("evidence_ids", entry)
        self.assertTrue(any(c["tool"] == "inspect_tls" and c["source"] == "bootstrap"
                            and c["outcome"] == "success" for c in checks))
        failed = [c for c in checks if c["tool"] == "analyze_security_config" and c["outcome"] == "failed"]
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0]["source"], "model_directed")
        self.assertTrue(failed[0]["error"])
        self.assertTrue(failed[0]["evidence_ids"])

        # REP-01: all three formats agree on the core facts (Markdown
        # escapes underscores in dynamic text, as the existing suite does).
        for text in (markdown, html_text):
            self.assertIn(report["assessment_id"], text)
            self.assertIn(report["completion"]["coverage_status"], text)
            self.assertIn("bootstrap", text)
            self.assertIn("failed", text)
            self.assertIn("Model-authored summary", text)
        self.assertIn(report["completion"]["reason"].replace("_", "\\_"), markdown)
        self.assertIn(report["completion"]["reason"], html_text)
        self.assertIn("deterministic\\_catalogue", markdown)
        self.assertIn("deterministic_catalogue", html_text)
        self.assertIn("model\\_interpretation", markdown)
        self.assertIn("model_interpretation", html_text)
        self.assertIn("Maximum budgets", markdown)
        self.assertIn("Maximum budgets", html_text)


class FindingQualityTests(unittest.TestCase):
    def test_overlapping_header_interpretation_is_contextual_and_evidence_preserved(self):
        deterministic = [
            {"check": "hsts_present", "title": "Missing HSTS header",
             "classification": "confirmed_observation", "evidence_ids": ["obs-1"]},
            {"check": "csp_present", "title": "Missing Content-Security-Policy",
             "classification": "confirmed_observation", "evidence_ids": ["obs-1"]},
            {"check": "server_banner", "title": "Server banner disclosed",
             "classification": "confirmed_observation", "evidence_ids": ["obs-1"]},
        ]
        interpretation = {"title": "Missing security headers and server disclosure",
                          "explanation": "Missing HSTS, CSP, X-Frame-Options and server software version.",
                          "impact": "Potential risk", "classification": "potential_model_interpretation",
                          "evidence_ids": ["obs-1"]}
        findings, contextual = _associate_overlapping_interpretations(deterministic + [interpretation])
        self.assertEqual(len(findings), 3)
        self.assertEqual(len(contextual), 1)
        self.assertEqual(contextual[0]["evidence_ids"], ["obs-1"])
        self.assertEqual({x["check"] for x in contextual[0]["related_deterministic_findings"]},
                         {"hsts_present", "csp_present", "server_banner"})

    def test_different_impact_and_non_overlapping_evidence_remain_separate(self):
        deterministic = {"check": "hsts_present", "title": "Missing HSTS header",
                         "classification": "confirmed_observation", "evidence_ids": ["obs-1"]}
        interpretation = {"title": "Potential account exposure", "explanation": "Session impact",
                          "impact": "Distinct session impact", "classification": "potential_model_interpretation",
                          "evidence_ids": ["obs-2"]}
        findings, contextual = _associate_overlapping_interpretations([deterministic, interpretation])
        self.assertEqual(len(findings), 2)
        self.assertEqual(contextual, [])

    def test_single_control_overlap_is_associated_not_duplicated(self):
        deterministic = [{"check": "hsts_present", "title": "Missing HSTS header",
                           "classification": "confirmed_observation", "evidence_ids": ["obs-1"]}]
        interpretation = {"title": "HSTS is missing",
                          "explanation": "HSTS is missing from the recorded response.",
                          "impact": "Potential risk", "classification": "potential_model_interpretation",
                          "evidence_ids": ["obs-1"]}
        findings, contextual = _associate_overlapping_interpretations(deterministic + [interpretation])
        self.assertEqual(len(findings), 1)  # the deterministic finding remains
        self.assertEqual(len(contextual), 1)  # the interpretation is associated, not duplicated
        self.assertEqual(contextual[0]["evidence_ids"], ["obs-1"])
        self.assertEqual(len(contextual[0]["related_deterministic_findings"]), 1)
        self.assertEqual(contextual[0]["related_deterministic_findings"][0]["check"], "hsts_present")
        self.assertEqual(contextual[0]["related_deterministic_findings"][0]["evidence_ids"], ["obs-1"])

    def test_control_mention_without_shared_evidence_remains_separate(self):
        deterministic = [{"check": "hsts_present", "title": "Missing HSTS header",
                           "classification": "confirmed_observation", "evidence_ids": ["obs-1"]}]
        interpretation = {"title": "HSTS is missing",
                          "explanation": "HSTS is missing from the response.",
                          "impact": "Potential risk", "classification": "potential_model_interpretation",
                          "evidence_ids": ["obs-2"]}
        findings, contextual = _associate_overlapping_interpretations(deterministic + [interpretation])
        self.assertEqual(len(findings), 2)
        self.assertEqual(contextual, [])

    def test_model_finding_severity_and_confidence_are_capped(self):
        target = WebTarget("https://127.0.0.1:8443/", "https", "127.0.0.1", 8443, "/")
        tools = WebsiteTools(target, {"127.0.0.1"}, AgentBudget(max_duration_seconds=20),
                             allow_private_lab=True)
        http = tools._record("http_request", target.url, {"status": 200})
        result = tools.record_potential_finding(
            "Critical claim", "Critical", "high", [http["id"]], "Because of observed headers",
            remediation="Apply hardening", skill_id="website-recon", impact="Limited impact.")
        finding = result["finding"]
        self.assertEqual(finding["severity"], "Low")
        self.assertEqual(finding["proposed_severity"], "Critical")
        self.assertEqual(finding["confidence"], "medium")
        self.assertEqual(finding["proposed_confidence"], "high")
        self.assertEqual(finding["classification"], "potential_model_interpretation")
        with self.assertRaises(ValidationError):
            tools.record_potential_finding(
                "Bad claim", "Extreme", "high", [http["id"]], "Because",
                remediation="r", skill_id="website-recon", impact="i")

    def test_text_only_then_corrective_completion(self):
        """COV-02 happy path: one corrective turn recovers the run."""
        script = [{"content": "thinking aloud"}, complete("Recovered after correction.")]
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, provider, _p, report = run_agent(script, site.url, tmp, mode="quick",
                                                 iterations=7, pages=8, requests=20, duration=90)
        self.assertTrue(provider.saw_correction)
        self.assertEqual(provider.call_count, 2)  # exactly one corrective turn
        self.assertTrue(report["executive_summary"]["agent_completed"])
        self.assertEqual(report["completion"]["reason"], "model_completed")
        self.assertEqual(len(report["model_response_events"]), 1)

    def test_http_budget_exhaustion_reason(self):
        """COV-01-R3: HTTP request budget exhaustion is explicit."""
        script = [
            tc("c1", "activate_skill", {"skill_id": "website-recon", "reason": "recon"}),
            lambda m: tc("c2", "crawl_site", {"start_url": target_url(m), "max_depth": 1,
                                              "max_pages": 5, "reason": "try crawl"}),
        ]
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, _p, _prog, report = run_agent(script, site.url, tmp, iterations=2, requests=2)
        self.assertFalse(report["executive_summary"]["agent_completed"])
        self.assertEqual(report["completion"]["reason"], "http_request_budget_exhausted")
        self.assertIn("http_request_budget_exhausted",
                      report["completion"]["coverage_basis"]["completion_reason"])
        http_checks = [c for c in report["checks_executed"] if c["tool"] == "crawl_site"]
        self.assertTrue(http_checks)

    def test_page_budget_exhaustion_reason(self):
        """COV-01-R3: page budget exhaustion is distinct from HTTP budget."""
        script = [
            tc("c1", "activate_skill", {"skill_id": "website-recon", "reason": "recon"}),
            lambda m: tc("c2", "http_request", {"url": target_url(m) + "about", "reason": "new page"}),
        ]
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, _p, _prog, report = run_agent(script, site.url, tmp, iterations=2, pages=1)
        self.assertFalse(report["executive_summary"]["agent_completed"])
        self.assertEqual(report["completion"]["reason"], "page_budget_exhausted")
        failed = [c for c in report["checks_executed"] if c["tool"] == "http_request"
                  and c["outcome"] == "skipped"]
        self.assertTrue(failed)
        self.assertIn("page budget exhausted", failed[0]["error"])


class CliExitCodeTests(unittest.TestCase):
    """COV-01-R1: exit status and messages reflect coverage, not merely
    that the agent loop finished."""

    def _report(self, agent_completed, coverage_completed):
        return {"executive_summary": {"agent_completed": agent_completed},
                "completion": {"coverage_completed": coverage_completed}}

    def test_exit_code_matrix(self):
        messages = []
        self.assertEqual(agent_cli._report_exit_code(self._report(True, True), messages.append), 0)
        self.assertIn("coverage satisfied", messages[-1])
        self.assertEqual(agent_cli._report_exit_code(self._report(True, False), messages.append), 1)
        self.assertIn("partial", messages[-1])
        self.assertEqual(agent_cli._report_exit_code(self._report(False, False), messages.append), 1)
        self.assertEqual(agent_cli._report_exit_code(self._report(False, True), messages.append), 1)

    def test_main_prints_partial_and_returns_nonzero(self):
        report = {"executive_summary": {"findings_total": 2, "agent_completed": True},
                  "coverage": {"pages_fetched": 1, "http_requests_used": 3, "agent_iterations": 2},
                  "completion": {"coverage_status": "partial", "coverage_completed": False,
                                 "reason": "model_completed"},
                  "report_paths": {"json": "/tmp/report.json"}}
        fake_agent, fake_provider, fake_registry = self._fakes(report)
        buf = io.StringIO()
        with patch.object(agent_cli, "ensure_omniroute", lambda *a, **k: None), \
                patch.object(agent_cli, "OmniRouteProvider", fake_provider), \
                patch.object(agent_cli, "SkillRegistry", fake_registry), \
                patch.object(agent_cli, "AssessmentAgent", fake_agent), \
                redirect_stdout(buf):
            code = agent_cli.main(["--target", "https://example.com/", "--scope", "example.com",
                                   "--mode", "quick", "--attest", "--attester", "Tester"])
        out = buf.getvalue()
        self.assertEqual(code, 1)
        self.assertIn("coverage is incomplete (partial assessment)", out)
        self.assertNotIn("Assessment complete (coverage satisfied)", out)

    def test_main_returns_zero_when_coverage_satisfied(self):
        report = {"executive_summary": {"findings_total": 0, "agent_completed": True},
                  "coverage": {"pages_fetched": 4, "http_requests_used": 9, "agent_iterations": 5},
                  "completion": {"coverage_status": "complete", "coverage_completed": True,
                                 "reason": "model_completed"},
                  "report_paths": {"json": "/tmp/report.json"}}
        fake_agent, fake_provider, fake_registry = self._fakes(report)
        buf = io.StringIO()
        with patch.object(agent_cli, "ensure_omniroute", lambda *a, **k: None), \
                patch.object(agent_cli, "OmniRouteProvider", fake_provider), \
                patch.object(agent_cli, "SkillRegistry", fake_registry), \
                patch.object(agent_cli, "AssessmentAgent", fake_agent), \
                redirect_stdout(buf):
            code = agent_cli.main(["--target", "https://example.com/", "--scope", "example.com",
                                   "--mode", "quick", "--attest", "--attester", "Tester"])
        self.assertEqual(code, 0)
        self.assertIn("Assessment complete (coverage satisfied).", buf.getvalue())

    @staticmethod
    def _fakes(report):
        class FakeAgent:
            def __init__(self, *args, **kwargs):
                pass

            def run(self, *args, **kwargs):
                return report

        class FakeProvider:
            model = "test-model"
            is_routing_combo = False
            last_served_model = ""

            def __init__(self, settings):
                pass

            def connect_and_verify(self, planning_tools=None):
                return [{"id": "test-model"}]

        class FakeRegistry:
            def __init__(self, path):
                pass

            def discover(self):
                return []

        return FakeAgent, FakeProvider, FakeRegistry


class DnsTests(unittest.TestCase):
    """DNS-01: empty vs error vs not_checked, apex/DMARC query names."""

    class FakeExecutor:
        registered = {"dig": object()}

        def register_binary(self, *args, **kwargs):
            return None

        def run_binary(self, name, args, timeout=None):
            host, rtype = args[0], args[1]
            if (host, rtype) == ("example.com", "CAA"):
                raise RuntimeError("dig boom")
            values = {
                ("www.example.com", "CNAME"): "example.com.",
                ("example.com", "MX"): "10 mail.example.com.",
                ("example.com", "TXT"): None,  # successful empty answer
                ("_dmarc.example.com", "TXT"): '"v=DMARC1; p=none"',
            }
            value = values.get((host, rtype))
            if value is None:
                return SimpleNamespace(stdout="")
            return SimpleNamespace(stdout=f"{host} 300 IN {rtype} {value}\n")

    def _tools(self, url, hostname):
        target = WebTarget(url, "https", hostname, 443, "/")
        return WebsiteTools(target, {hostname}, AgentBudget(max_duration_seconds=60),
                            allow_private_lab=True)

    def test_structured_results_distinguish_outcomes(self):
        tools = self._tools("https://www.example.com/", "www.example.com")
        with patch.object(webtools_module, "_resolve_origin",
                          return_value=["198.51.100.10"]), \
                patch("cyberops.tools.executor.ToolExecutor", self.FakeExecutor):
            result = tools.lookup_dns()
        results = result["dns_results"]
        self.assertEqual(results["MX"]["status"], "records")
        self.assertEqual(results["MX"]["query_name"], "example.com")
        self.assertEqual(results["TXT"]["status"], "empty")
        self.assertEqual(results["CAA"]["status"], "error")
        self.assertEqual(results["CAA"]["values"], [])
        self.assertTrue(results["CAA"]["error"])
        self.assertEqual(results["DMARC_TXT"]["query_name"], "_dmarc.example.com")
        self.assertEqual(results["DMARC_TXT"]["status"], "records")
        self.assertEqual(results["CNAME"]["query_name"], "www.example.com")
        # Legacy aggregates remain available for existing consumers.
        self.assertEqual(result["dns_records"]["MX"], ["10 mail.example.com."])
        self.assertEqual(result["dns_records"]["CAA"], [])

    def test_ip_literal_is_not_checked_not_failed(self):
        tools = self._tools("https://127.0.0.1/", "127.0.0.1")
        with patch.object(webtools_module, "_resolve_origin", return_value=["127.0.0.1"]), \
                patch("cyberops.tools.executor.ToolExecutor", self.FakeExecutor):
            result = tools.lookup_dns()
        for key in ("MX", "CAA", "DMARC_TXT"):
            self.assertEqual(result["dns_results"][key]["status"], "not_checked")

    def test_organizational_domain(self):
        self.assertEqual(_organizational_domain("www.example.com"), "example.com")
        self.assertEqual(_organizational_domain("example.com"), "example.com")
        self.assertEqual(_organizational_domain("app.example.co.uk"), "example.co.uk")
        self.assertEqual(_organizational_domain("127.0.0.1"), "127.0.0.1")


class RobotsSitemapTests(unittest.TestCase):
    """ROB-01 + DISC-01-R1: declared sitemaps vs page locations, scope."""

    def _response(self, body):
        return {"status": 200, "url": "https://example.test/", "headers": [], "cookies": [],
                "content_type": "text/plain", "body_bytes": len(body), "body_capped": False,
                "body": body.encode() if isinstance(body, str) else body,
                "parser": _PageParser(), "redirects": [], "pinned_ip": "127.0.0.1",
                "tls_verified": False}

    def test_separation_dedup_count_and_rejection(self):
        target = WebTarget("https://example.test/", "https", "example.test", 443, "/")
        tools = WebsiteTools(target, {"example.test"}, AgentBudget(max_duration_seconds=60))
        robots = ("User-agent: *\nDisallow: /private\n"
                  "Sitemap: /sitemap.xml\nSitemap: https://evil.example/sitemap.xml\n")
        sitemap = ("<urlset>"
                   "<loc>https://example.test/a</loc><loc>https://example.test/a</loc>"
                   "<loc>/</loc><loc>https://evil.example/x</loc>"
                   "<loc>ht tp://bad loc</loc><loc>/b</loc></urlset>")

        def fake_fetch(url, html_parse=True):
            return self._response(robots if url.endswith("robots.txt") else sitemap)

        tools._fetch = fake_fetch
        result = tools.inspect_robots_sitemap()
        self.assertEqual(result["declared_sitemaps"], ["https://example.test/sitemap.xml"])
        self.assertEqual(result["robots"]["sitemaps"], ["https://example.test/sitemap.xml"])
        self.assertEqual(result["sitemap"]["locations"],
                         ["https://example.test/a", "https://example.test/", "https://example.test/b"])
        self.assertEqual(result["sitemap"]["locations_count"], len(result["sitemap"]["locations"]))
        self.assertEqual(result["sitemap_urls"], result["sitemap"]["locations"])
        rejected = result["rejected_sitemap_references"]
        self.assertTrue(any(r["host"] == "evil.example" for r in rejected))
        # Rejection evidence carries host+reason only, never the full URL.
        self.assertNotIn("evil.example/x", json.dumps(rejected))
        self.assertNotIn("evil.example/sitemap.xml", json.dumps(rejected))

    def test_inventory_excludes_out_of_scope_sitemap_urls(self):
        target = WebTarget("https://example.test/", "https", "example.test", 443, "/")
        observations = [{"id": "obs-1", "tool": "inspect_robots_sitemap",
                         "url": "https://example.test/sitemap.xml",
                         "data": {"sitemaps": ["https://evil.example/sm.xml"],
                                  "locations": ["https://example.test/a", "https://evil.example/x"]}}]
        inventory = _build_url_inventory({}, observations, target=target,
                                         allowed_hosts={"example.test"})
        urls = [e["url"] for e in inventory["sitemap_urls"]]
        self.assertEqual(urls, ["https://example.test/a"])


class CanonicalIdentityAndCacheTests(unittest.TestCase):
    """DISC-01-R2 + EVID-01: canonical identity, no duplicate observations."""

    def _tools_with_fake_fetch(self):
        target = WebTarget("https://example.test/", "https", "example.test", 443, "/")
        tools = WebsiteTools(target, {"example.test"}, AgentBudget(max_duration_seconds=60),
                             allow_private_lab=True)

        def fake_fetch(url, html_parse=True):
            return {"status": 200, "url": url, "headers": [], "cookies": [],
                    "content_type": "text/html", "body_bytes": 2, "body_capped": False,
                    "body": b"ok", "parser": _PageParser(), "redirects": [],
                    "pinned_ip": "127.0.0.1", "tls_verified": False, "from_cache": False}

        tools._fetch = fake_fetch
        return tools

    def test_distinct_redacted_urls_remain_distinct_and_cache_reuse(self):
        tools = self._tools_with_fake_fetch()
        url_a = "https://example.test/" + "a" * 30
        url_b = "https://example.test/" + "b" * 30
        first = tools.http_request(url_a)
        second_a = tools.http_request(url_a)
        second_b = tools.http_request(url_b)
        # Both display identically after redaction, yet stay distinct pages.
        displays = {page["url"] for page in tools.pages.values()}
        self.assertEqual(len(tools.pages), 2)
        self.assertEqual(len(displays), 1)
        # EVID-01: the repeat fetch reuses the original observation.
        self.assertTrue(second_a["cached"])
        self.assertEqual(second_a["evidence_id"], first["evidence_id"])
        self.assertNotEqual(second_b["evidence_id"], first["evidence_id"])
        http_obs = [x for x in tools.observations if x["tool"] == "http_request"]
        self.assertEqual(len(http_obs), 2)


class RedactionTests(unittest.TestCase):
    """EVID-02: configured terms never leak into any report format."""

    def test_sensitive_term_in_finding_and_summary_is_redacted_everywhere(self):
        term = "TOPSECRETXYZ"
        script = [
            tc("c1", "activate_skill", {"skill_id": "session-security-review", "reason": "session"}),
            lambda m: tc("c2", "record_potential_finding", {
                "title": f"{term} titled finding", "severity": "Low", "confidence": "low",
                "evidence_ids": [homepage_id(m)], "skill_id": "session-security-review",
                "impact": f"mentions {term}", "explanation": f"observed {term}",
                "remediation": "rotate secrets.", "reason": "interpret evidence"}),
            complete(f"Summary leaking {term} here."),
        ]
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, _p, _prog, report = run_agent(script, site.url, tmp, mode="quick",
                                              iterations=7, pages=8, requests=20, duration=90,
                                              redaction_terms=[term])
            texts = {kind: Path(path).read_text() for kind, path in report["report_paths"].items()}
            evidence_files = list((Path(tmp) / "data" / "evidence").glob("*.json"))
            evidence_text = "".join(p.read_text() for p in evidence_files)
            aggregate_record = None
            for path in evidence_files:
                data = json.loads(path.read_text())
                if data.get("capability") == "website-assessment-agent":
                    aggregate_record = data

        for kind, text in texts.items():
            self.assertNotIn(term, text, kind)
        self.assertNotIn(term, json.dumps(report))
        self.assertNotIn(term, evidence_text)
        self.assertIn("[REDACTED]", report["findings"][-1]["title"])
        self.assertIn("[REDACTED]", report["agent_summary"]["text"])
        # Integrity: the aggregate evidence record still verifies.
        from cyberops.models import verify_evidence_dict
        self.assertIsNotNone(aggregate_record)
        self.assertTrue(verify_evidence_dict(aggregate_record))


class CatalogueQualityTests(unittest.TestCase):
    """CORS-01 context, TLS-01 expiry thresholds."""

    def test_cors_context_recorded_and_conservative(self):
        checks, findings = http_catalogue(200, [
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Vary", "Origin")])
        cors = [f for f in findings if f.check == "cors_wildcard_credentials"]
        self.assertEqual(len(cors), 1)
        self.assertEqual(cors[0].severity, "Low")
        for fragment in ("Vary: Origin", "Origin header sent: no",
                         "Access-Control-Allow-Credentials: true"):
            self.assertIn(fragment, cors[0].observed)
        self.assertIn("not established", cors[0].title)
        check = next(c for c in checks if c["check"] == "cors_wildcard_credentials")
        self.assertEqual(check["severity"], "Low")

    def test_tls_expiry_thresholds(self):
        def days_case(days):
            checks, findings = tls_catalogue({}, None, {}, {}, days)
            expiry = [f for f in findings if f.check == "cert_expiry"]
            return checks, expiry

        _c, expiry89 = days_case(89)
        self.assertEqual([f.severity for f in expiry89], ["Informational"])
        self.assertIn("maintenance", expiry89[0].title)
        _c, expiry14 = days_case(14)
        self.assertEqual([f.severity for f in expiry14], ["Informational"])
        _c, expiry13 = days_case(13)
        self.assertEqual([f.severity for f in expiry13], ["Medium"])
        checks90, expiry90 = days_case(90)
        self.assertEqual(expiry90, [])
        self.assertTrue(any(c["check"] == "cert_expiry" and c["status"] == "pass" for c in checks90))


class CoverageRobustnessTests(unittest.TestCase):
    """COV-01-R4: malformed evidence never crashes nor earns coverage."""

    def test_evaluate_coverage_malformed_inputs(self):
        verdict = evaluate_coverage(
            mode=None, https="yes", pages_fetched="3", http_requests_used=None,
            iterations_used="many", checks="inspect_tls", model_actions=1.5,
            candidate_pages=None, scripts="x", api_routes=[], skills_activated=-2,
            elapsed_seconds="soon", model_justification=False,
            provider_failure=False, audit_failure=False,
            completion_reason="http_request_budget_exhausted")
        self.assertFalse(verdict["completed"])
        self.assertNotEqual(verdict["status"], "complete")
        self.assertEqual(verdict["basis"]["pages_fetched"], 0)
        self.assertEqual(verdict["basis"]["checks"], [])
        self.assertEqual(verdict["basis"]["completion_reason"], "http_request_budget_exhausted")

    def test_inventory_malformed_inputs(self):
        page_map = {"https://example.test/": {
            "url": "https://example.test/", "evidence_id": "obs-1", "status": 200,
            "links": "https://example.test/not-a-list"}}
        observations = [
            {"id": "obs-2", "tool": "crawl_site", "url": "https://example.test/",
             "data": {"routes_discovered": None}},
            {"id": "obs-3", "tool": "inspect_robots_sitemap", "url": "https://example.test/x",
             "data": {"locations": None, "sitemaps": "nope"}},
            "not-a-dict",
        ]
        inventory = _build_url_inventory(page_map, observations)
        self.assertEqual([e["url"] for e in inventory["verified_fetched"]],
                         ["https://example.test/"])
        self.assertEqual(inventory["discovered_links"], [])
        self.assertEqual(inventory["sitemap_urls"], [])


class _QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        import sys
        if isinstance(sys.exc_info()[1], (ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


class _DeadlineHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        return

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        try:
            if path == "/drip":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", "100000")
                self.end_headers()
                for _ in range(60):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.15)
            elif path == "/r1":
                self.send_response(302)
                self.send_header("Location", "/r2")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif path == "/r2":
                self.send_response(302)
                self.send_header("Location", "/r3")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif path == "/r3":
                self.send_response(302)
                self.send_header("Location", "/final")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif path == "/rout":
                self.send_response(302)
                self.send_header("Location", "https://example.com/evil")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                body = b"<html>ok</html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.close_connection = True


class DeadlineAndRedirectTests(unittest.TestCase):
    """SEC-01 total deadline and SEC-02 configured redirect limit."""

    @classmethod
    def setUpClass(cls):
        cls.server = _QuietServer(("127.0.0.1", 0), _DeadlineHandler)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def _tools(self, **budget_kwargs):
        url = f"http://127.0.0.1:{self.port}/"
        target = WebTarget(url, "http", "127.0.0.1", self.port, "/")
        budget = AgentBudget(max_duration_seconds=60, **budget_kwargs)
        return WebsiteTools(target, {"127.0.0.1"}, budget, allow_private_lab=True)

    def test_slow_drip_hits_total_deadline(self):
        start = time.monotonic()
        with self.assertRaises(ToolError) as caught:
            self._tools(request_timeout_seconds=1.0)._fetch(f"http://127.0.0.1:{self.port}/drip")
        elapsed = time.monotonic() - start
        self.assertIn("total deadline", str(caught.exception))
        self.assertLess(elapsed, 6.0)

    def test_fast_response_still_works(self):
        response = self._tools(request_timeout_seconds=2.0)._fetch(f"http://127.0.0.1:{self.port}/final")
        self.assertEqual(response["status"], 200)
        self.assertFalse(response["from_cache"])

    def test_configured_redirect_limit_exact(self):
        tools = self._tools(request_timeout_seconds=2.0, max_redirects=2)
        with self.assertRaises(ToolError) as caught:
            tools._fetch(f"http://127.0.0.1:{self.port}/r1")
        self.assertIn("redirect limit (2) reached", str(caught.exception))

        tools3 = self._tools(request_timeout_seconds=2.0, max_redirects=3)
        response = tools3._fetch(f"http://127.0.0.1:{self.port}/r1")
        self.assertEqual(response["status"], 200)
        self.assertEqual(len(response["redirects"]), 3)

    def test_out_of_scope_redirect_refused(self):
        tools = self._tools(request_timeout_seconds=2.0, max_redirects=3)
        with self.assertRaises(ValidationError):
            tools._fetch(f"http://127.0.0.1:{self.port}/rout")


if __name__ == "__main__":
    unittest.main()
