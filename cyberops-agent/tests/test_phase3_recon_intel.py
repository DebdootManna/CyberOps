"""Phase 3 tests: intelligent reconnaissance, endpoint inventory, adaptive
planning, finding validation, bootstrap deny checks, and report consistency.

All tests are strictly offline using mocked responses and local loopback
fixtures only. No external targets or LLM providers are contacted.
"""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from cyberops.agent.core import (AssessmentAgent, ProgressEvent,
                                 _associate_overlapping_interpretations)
from cyberops.agent.intel import (build_endpoint_inventory, build_planning_brief,
                                  build_remediation_plan,
                                  validate_and_deduplicate_findings)
from cyberops.agent.lab import LabServer
from cyberops.agent.webtools import (AgentBudget, WebTarget, WebsiteTools,
                                     _safe_display_url, _validate_url,
                                     normalize_url)
from cyberops.config import Settings
from cyberops.evidence.store import EvidenceStore
from cyberops.models import verify_evidence_dict, verify_observation_hashes
from cyberops.skills.registry import SkillRegistry

APP_ROOT = Path(__file__).resolve().parents[1]


def _tc(cid, name, args):
    return {"tool_calls": [{"id": cid, "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)}}]}


def _complete(summary="done"):
    return _tc("done", "complete_assessment",
               {"summary": summary, "limitations": [], "reason": "done"})


class _ScriptedProvider:
    name = "omniroute-scripted"
    model = "auto/coding:free"
    last_served_model = "test-free-model"

    @property
    def provider_info(self):
        return {"provider": self.name, "model": self.model,
                "routing_combo": True, "free_tier_alias": True}

    def __init__(self, script):
        self.script = list(script)
        self.call_count = 0

    def chat(self, messages, tools=None, tool_choice="auto", timeout=45.0):
        self.call_count += 1
        item = self.script.pop(0)
        return item(messages) if callable(item) else item


def _build_agent(tmp: str, provider, *, iterations=15, pages=20, requests=50,
                 depth=3, duration=120):
    settings = Settings.load(root=APP_ROOT)
    settings.project_root = Path(tmp)
    settings.evidence_dir = "data/evidence"
    settings.audit_log = "data/audit.jsonl"
    settings.skills_dir = str(APP_ROOT / "skills")
    registry = SkillRegistry(settings.skills_path())
    registry.discover()
    events: list[ProgressEvent] = []
    budget = AgentBudget(max_iterations=iterations, max_http_requests=requests,
                         max_crawl_depth=depth, max_pages=pages,
                         max_duration_seconds=duration)
    agent = AssessmentAgent(settings, registry, provider,
                            event_sink=events.append,
                            progress=lambda _m: None,
                            budget=budget, provider_verified=True)
    return agent, events


def _context(messages):
    return json.loads(messages[1]["content"].split("Initial structured context: ", 1)[1])


class UrlNormalizationTests(unittest.TestCase):
    def test_normalizes_scheme_host_default_port_dots_trailing_slash_and_fragment(self):
        self.assertEqual(
            normalize_url("HTTPS://Example.COM:443/a/b/../c/#section"),
            "https://example.com/a/c/",
        )
        self.assertEqual(
            normalize_url("http://Example.com:80/docs"),
            "http://example.com/docs",
        )
        self.assertEqual(
            normalize_url("https://example.com:8443/./api/v1?a=1#frag"),
            "https://example.com:8443/api/v1?a=1",
        )
        self.assertEqual(normalize_url("ftp://example.com/file"), "")
        self.assertEqual(normalize_url("not a url"), "")


class DiscoveryAndRedirectTests(unittest.TestCase):
    def test_redirect_same_origin_followed_and_cross_origin_refused(self):
        class _RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/old":
                    self.send_response(301)
                    self.send_header("Location", "/new")
                    self.end_headers()
                elif self.path == "/external":
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example.invalid/")
                    self.end_headers()
                else:
                    body = b"<!doctype html><html><meta name='generator' content='TestCMS 2.0'><body>ok</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("X-Generator", "TestGen 1.1")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, *_args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            target = WebTarget(base + "/", "http", "127.0.0.1", server.server_port, "/")
            tools = WebsiteTools(target, {"127.0.0.1"}, AgentBudget(max_redirects=3),
                                 allow_private_lab=True)
            res = tools.http_request(base + "/old")
            self.assertEqual(res["summary"]["status"], 200)
            self.assertEqual(len(res["summary"]["redirects"]), 1)
            self.assertEqual(res["summary"]["redirects"][0]["status"], 301)
            self.assertIn("TestCMS 2.0", res["summary"]["meta_generators"])
            self.assertTrue(any(k.lower() == "x-generator" for k, _ in res["summary"]["headers"]))
            with self.assertRaises(Exception):
                tools.http_request(base + "/external")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_robots_allow_crawl_delay_and_sitemapindex_separation(self):
        target = WebTarget("https://example.test/", "https", "example.test", 443, "/")
        tools = WebsiteTools(target, {"example.test"}, AgentBudget())
        robots = (
            "User-agent: *\n"
            "Disallow: /admin\n"
            "Allow: /public\n"
            "Crawl-delay: 2\n"
            "Sitemap: /sitemap-index.xml\n"
            "Sitemap: https://other.example/bad.xml\n"
        )
        sitemap_index = (
            "<sitemapindex>"
            "<sitemap><loc>https://example.test/sitemap-pages.xml</loc></sitemap>"
            "<sitemap><loc>https://outside.example/sitemap.xml</loc></sitemap>"
            "</sitemapindex>"
        )

        def fake_fetch(url, html_parse=True):
            body = robots if url.endswith("/robots.txt") else sitemap_index
            return {"status": 200, "url": url, "headers": [], "cookies": [],
                    "content_type": "text/plain", "body_bytes": len(body),
                    "body_capped": False, "body": body.encode()}

        with patch.object(WebsiteTools, "_fetch", side_effect=fake_fetch):
            out = tools.inspect_robots_sitemap()
        self.assertEqual(out["robots"]["rules_disallow"], ["/admin"])
        self.assertEqual(out["robots"]["rules_allow"], ["/public"])
        self.assertEqual(out["robots"]["crawl_delay"], "2")
        self.assertTrue(out["sitemap"]["sitemap_index"])
        self.assertEqual(out["sitemap"]["locations"], [])
        self.assertIn("https://example.test/sitemap-index.xml", out["declared_sitemaps"])
        self.assertIn("https://example.test/sitemap-pages.xml", out["declared_sitemaps"])
        self.assertFalse(any("outside.example" in u or "other.example" in u
                             for u in out["declared_sitemaps"]))

    def test_javascript_extracts_inferred_api_methods_and_never_marks_verified(self):
        js = (
            "fetch('/api/items', { method: 'POST', headers: {} });\n"
            "axios.delete('/api/items/123');\n"
            "xhr.open('PUT', '/api/profile');\n"
            "const other = '/dashboard';\n"
            "const bad = 'https://evil.example/api/steal';\n"
        )
        target = WebTarget("https://example.test/", "https", "example.test", 443, "/")
        tools = WebsiteTools(target, {"example.test"}, AgentBudget())
        fake = {"status": 200, "url": "https://example.test/app.js",
                "content_type": "application/javascript",
                "body_bytes": len(js), "body_capped": False, "body": js.encode()}
        with patch.object(WebsiteTools, "_fetch", return_value=fake):
            res = tools.inspect_javascript("https://example.test/app.js")
        cands = {(c["url"], c["method"]) for c in res["api_endpoint_candidates"]}
        self.assertIn(("https://example.test/api/items", "POST"), cands)
        self.assertIn(("https://example.test/api/items/123", "DELETE"), cands)
        self.assertIn(("https://example.test/api/profile", "PUT"), cands)
        self.assertTrue(all(c["verified"] is False for c in res["api_endpoint_candidates"]))
        self.assertFalse(any("evil.example" in c["url"] for c in res["api_endpoint_candidates"]))

        inv = build_endpoint_inventory({}, tools.observations, target=target,
                                       allowed_hosts={"example.test"},
                                       validator=_validate_url, display_fn=_safe_display_url)
        by_url = {e["url"]: e for e in inv["endpoints"]}
        self.assertEqual(by_url["https://example.test/app.js"]["verification_status"], "observed_verified")
        self.assertEqual(by_url["https://example.test/api/items"]["verification_status"], "inferred")
        self.assertIn("POST", by_url["https://example.test/api/items"]["methods"])
        self.assertFalse(by_url["https://example.test/api/items"]["verified"])
        self.assertEqual(by_url["https://example.test/dashboard"]["verification_status"], "unverified_reference")

    def test_form_discovery_captures_password_enctype_and_scope(self):
        html_doc = (
            "<html><body>"
            "<form action='/login' method='post' enctype='application/x-www-form-urlencoded'>"
            "<input name='user' type='text' required>"
            "<input name='pass' type='password' required></form>"
            "<form action='https://outside.example/submit' method='post'>"
            "<input name='x' type='text'></form>"
            "</body></html>"
        )
        from cyberops.agent.webtools import _PageParser
        parser = _PageParser()
        parser.feed(html_doc)
        target = WebTarget("https://example.test/", "https", "example.test", 443, "/")
        tools = WebsiteTools(target, {"example.test"}, AgentBudget())
        summary = tools._summarize_page({
            "status": 200, "url": target.url, "headers": [], "cookies": [],
            "content_type": "text/html", "body_bytes": len(html_doc),
            "body_capped": False, "redirects": [], "parser": parser,
            "pinned_ip": "203.0.113.10", "tls_verified": True,
        }, target.url)
        self.assertEqual(len(summary["forms"]), 2)
        self.assertTrue(summary["forms"][0]["has_password_field"])
        self.assertEqual(summary["forms"][0]["enctype"], "application/x-www-form-urlencoded")
        self.assertTrue(summary["forms"][1].get("out_of_scope"))
        self.assertFalse(summary["forms"][0]["submitted"])

    def test_crawl_respects_depth_and_request_budgets(self):
        class _TreeHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                pages = {
                    "/": b"<html><a href='/d1'>d1</a></html>",
                    "/d1": b"<html><a href='/d2'>d2</a></html>",
                    "/d2": b"<html><a href='/d3'>d3</a></html>",
                    "/d3": b"<html>done</html>",
                }
                body = pages.get(self.path, b"not found")
                self.send_response(200 if self.path in pages else 404)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), _TreeHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            target = WebTarget(base + "/", "http", "127.0.0.1", server.server_port, "/")
            tools = WebsiteTools(target, {"127.0.0.1"},
                                 AgentBudget(max_crawl_depth=1, max_http_requests=10, max_pages=10),
                                 allow_private_lab=True)
            res = tools.crawl_site(base + "/", max_depth=1, max_pages=10)
            fetched_urls = {p["url"] for p in res["pages"]}
            self.assertIn(base + "/", fetched_urls)
            self.assertIn(base + "/d1", fetched_urls)
            self.assertNotIn(base + "/d3", fetched_urls)
            self.assertLessEqual(tools.budget.http_requests_used, 10)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class ValidationAndPlanningTests(unittest.TestCase):
    def test_validation_rejects_unsupported_caps_model_severity_and_deduplicates(self):
        observations = [
            {"id": "obs-0001", "tool": "http_request", "url": "https://example.test/", "sha256": "aaa111"},
            {"id": "obs-0002", "tool": "tool_error", "url": "https://example.test/", "sha256": "bbb222"},
        ]
        raw = [
            {"check": "hsts_present", "title": "Missing HSTS", "severity": "Medium",
             "evidence_ids": ["obs-0001"], "affected_url": "https://example.test/",
             "remediation": "Enable HSTS.", "classification": "confirmed_observation"},
            {"check": "hsts_present", "title": "Missing HSTS", "severity": "Medium",
             "evidence_ids": ["obs-0001"], "affected_url": "https://example.test/",
             "remediation": "Enable HSTS.", "classification": "confirmed_observation"},
            {"title": "Hallucinated Critical RCE", "severity": "Critical", "confidence": "high",
             "evidence_ids": ["obs-0002"], "affected_url": "https://example.test/",
             "classification": "potential_model_interpretation"},
            {"title": "Speculative cookie issue", "severity": "High", "confidence": "high",
             "evidence_ids": ["obs-0001"], "affected_url": "https://example.test/",
             "explanation": "Cookie lacks flags", "remediation": "Set HttpOnly and Secure.",
             "classification": "potential_model_interpretation"},
            {"check": "info_note", "title": "Informational note", "severity": "Informational",
             "evidence_ids": ["obs-0001"], "affected_url": "https://example.test/",
             "remediation": "Review metadata.", "classification": "confirmed_observation"},
        ]
        retained, contextual, summary = validate_and_deduplicate_findings(
            raw, observations, {"http-security-analysis": {}},
            _associate_overlapping_interpretations)
        self.assertEqual(summary["rejected_count"], 1)
        self.assertEqual(summary["duplicates_merged"], 1)
        self.assertEqual(summary["confirmed_observations"], 1)
        self.assertEqual(summary["informational_observations"], 1)
        self.assertEqual(summary["potential_interpretations"], 1)
        self.assertEqual(contextual, [])
        for f in retained:
            self.assertEqual(f["evidence_hashes"], {"obs-0001": "aaa111"})
            self.assertFalse(f["exploitability_proven"])
        model_f = next(f for f in retained if f["classification"] == "potential_model_interpretation")
        self.assertEqual(model_f["severity"], "Low")
        self.assertEqual(model_f["confidence"], "medium")
        self.assertEqual(model_f["validation_status"], "unconfirmed_interpretation")

        plan = build_remediation_plan(retained)
        self.assertEqual(plan[0]["severity"], "Medium")
        self.assertEqual(plan[0]["priority"], 1)

    def test_adaptive_planning_brief_prioritizes_gaps_and_low_budget(self):
        page_map = {"https://example.test/": {
            "url": "https://example.test/", "evidence_id": "obs-0001", "status": 200,
            "script_urls": ["https://example.test/app.js"],
            "cookies": [{"name": "sid"}],
        }}
        observations = [
            {"id": "obs-0001", "tool": "http_request", "url": "https://example.test/", "data": {}},
        ]
        ep_inv = {"endpoints": [
            {"url": "https://example.test/login", "path": "/login",
             "category": "auth_interface", "verification_status": "discovered"},
            {"url": "https://example.test/about", "path": "/about",
             "category": "page", "verification_status": "discovered"},
        ]}
        brief = build_planning_brief(
            target_url="https://example.test/", mode="comprehensive",
            page_map=page_map, observations=observations, findings=[],
            endpoint_inventory=ep_inv, activated_skills={},
            iterations_remaining=10, http_requests_remaining=20, pages_remaining=10,
            api_spec_detected=True, api_spec_analyzed=False,
        )
        actions = [p["action"] for p in brief["next_priorities"]]
        self.assertIn("analyze_security_config", actions)
        self.assertIn("inspect_openapi", actions)
        self.assertIn("inspect_javascript", actions)
        self.assertIn("crawl_site", actions)
        self.assertEqual(brief["budget_status"], "normal")

        low_brief = build_planning_brief(
            target_url="https://example.test/", mode="quick",
            page_map=page_map, observations=observations, findings=[],
            endpoint_inventory=ep_inv, activated_skills={},
            iterations_remaining=1, http_requests_remaining=0, pages_remaining=0,
        )
        self.assertTrue(low_brief["budget_status"].startswith("critical_budget"))


class BootstrapDenyAndReportParityTests(unittest.TestCase):
    def test_bootstrap_respects_denied_skill_manifest(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            agent, _events = _build_agent(tmp, _ScriptedProvider([_complete()]))
            orig_get = agent.registry.get

            def fake_get(skill_id):
                skill = orig_get(skill_id)
                if skill_id == "passive-recon":
                    import copy
                    clone = copy.deepcopy(skill)
                    clone.manifest.permission = "deny"
                    return clone
                return skill

            with patch.object(agent.registry, "get", side_effect=fake_get):
                report = agent.run(site.url, ["127.0.0.1"], mode="quick",
                                   attester="tester", attested=True, allow_private_lab=True)
            dns_checks = [c for c in report["checks_executed"] if c["tool"] == "lookup_dns"]
            self.assertEqual(len(dns_checks), 1)
            self.assertEqual(dns_checks[0]["outcome"], "failed")
            self.assertIn("denied by its manifest", dns_checks[0]["error"])

    def test_loopback_assessment_produces_consistent_json_md_html_and_verifiable_evidence(self):
        script = [
            lambda m: _tc("c1", "crawl_site", {"start_url": _context(m)["target"]["url"],
                                               "max_depth": 2, "max_pages": 10,
                                               "reason": "discover linked pages"}),
            lambda m: _tc("c2", "analyze_security_config",
                          {"evidence_id": next(x["id"] for x in _context(m)["initial_reconnaissance"]
                                               if x["tool"] == "http_request"),
                           "reason": "run deterministic header analysis"}),
            _complete("Completed Phase 3 loopback verification."),
        ]
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            agent, events = _build_agent(tmp, _ScriptedProvider(script))
            report = agent.run(site.url, ["127.0.0.1"], mode="standard",
                               attester="phase3 verifier", attested=True, allow_private_lab=True)
            md = Path(report["report_paths"]["markdown"]).read_text(encoding="utf-8")
            ht = Path(report["report_paths"]["html"]).read_text(encoding="utf-8")
            ev_list = json.loads((Path(report["report_paths"]["json"]).parent / "evidence.json").read_text())
            agg = EvidenceStore(agent.settings.evidence_path()).load(report["aggregate_evidence_ref"]["run_id"])

        # Structured planning_priority events emitted.
        self.assertTrue(any(e.name == "planning_priority" for e in events))
        # Observations and aggregate evidence hashes verify cleanly.
        self.assertEqual(verify_observation_hashes(ev_list), [])
        self.assertTrue(verify_evidence_dict(agg))
        self.assertIn("endpoint_inventory", agg["result"])
        self.assertIn("remediation_plan", agg["result"])
        self.assertIn("validation_summary", agg["result"])
        self.assertTrue(agg["findings"])

        # All three report formats agree on key Phase 3 sections.
        for label in (
            "Assessment coverage by category",
            "Endpoint inventory",
            "Prioritized remediation recommendations",
            "Discovery source breakdown",
            "Validation",
        ):
            self.assertIn(label, md)
            self.assertIn(label, ht)
        ep_sum = report["attack_surface"]["endpoint_inventory"]["summary"]
        self.assertGreaterEqual(ep_sum["verified_count"], 3)
        self.assertGreater(ep_sum["api_candidates_total"], 0)
        self.assertIn("endpoint_inventory", report["attack_surface"])
        self.assertIn("coverage_by_category", report)
        self.assertIn("remediation_plan", report)
        self.assertIn("validation_summary", report)


class Phase31AccuracyAndIntegrityTests(unittest.TestCase):
    """Phase 3.1 regressions: scope consistency, dedup, finding_nature, planning."""

    def test_scope_classification_suffix_scheme_port_additional_host_and_unknown(self):
        from cyberops.agent.intel import _classify_scope
        target = WebTarget("https://example.test/", "https", "example.test", 443, "/")
        allowed = {"example.test", "api.example.test"}

        cases = [
            ("https://example.test/about", "same_origin"),
            ("HTTPS://EXAMPLE.TEST:443/about", "same_origin"),
            ("https://api.example.test/v1", "authorized_additional_host"),
            ("http://example.test/about", "authorized_additional_host"),
            ("https://example.test:8443/about", "authorized_additional_host"),
            ("https://example.test.evil.com/", "external"),
            ("https://notexample.test/", "external"),
            ("https://evil.example/x", "external"),
            ("ftp://example.test/file", "unknown"),
            ("https://user:pass@example.test/", "unknown"),
            ("not-a-url", "unknown"),
        ]
        for raw, expected in cases:
            with self.subTest(url=raw):
                status, _disp, _ident, _reason = _classify_scope(
                    raw, target, allowed, False,
                    validator=_validate_url, display_fn=_safe_display_url)
                self.assertEqual(status, expected)

    def test_inventory_blocks_out_of_scope_across_html_js_openapi_and_redirects(self):
        target = WebTarget("https://example.test/", "https", "example.test", 443, "/")
        allowed = {"example.test", "api.example.test"}
        page_map = {
            "https://example.test/": {
                "url": "https://example.test/",
                "evidence_id": "obs-0001",
                "status": 200,
                "content_type": "text/html",
                "links": [
                    "https://example.test/ok",
                    "https://example.test.evil.com/phish",
                    "http://example.test/downgrade",
                    "https://api.example.test/v1",
                ],
                "script_urls": [
                    "https://example.test/app.js",
                    "https://cdn.example.test.evil.com/x.js",
                ],
                "forms": [
                    {"action": "https://example.test:8443/submit", "method": "POST", "inputs": []},
                ],
                "redirects": [{"status": 302, "to": "https://evil.example/redirect"}],
            }
        }
        observations = [
            {"id": "obs-0002", "tool": "inspect_javascript", "url": "https://example.test/app.js",
             "data": {"http_status": 200, "content_type": "application/javascript",
                      "same_origin_route_references": [
                          "https://example.test/real-ref",
                          "https://example.test.evil.com/bad-js-ref",
                          "//evil.example/proto-rel",
                      ],
                      "api_endpoint_candidates": []}},
            {"id": "obs-0003", "tool": "inspect_openapi", "url": "https://example.test/openapi.json",
             "data": {"routes": [
                 {"path": "/api/public", "methods_documented": ["GET"]},
                 {"path": "//evil.example/steal", "methods_documented": ["GET"]},
             ]}},
        ]
        inv = build_endpoint_inventory(
            page_map, observations, target=target, allowed_hosts=allowed,
            validator=_validate_url, display_fn=_safe_display_url)
        in_scope = {e["url"] for e in inv["endpoints"]}
        self.assertIn("https://example.test/ok", in_scope)
        self.assertIn("https://example.test/real-ref", in_scope)
        self.assertIn("https://example.test/api/public", in_scope)
        for bad in (
            "https://example.test.evil.com/phish",
            "http://example.test/downgrade",
            "https://api.example.test/v1",
            "https://cdn.example.test.evil.com/x.js",
            "https://example.test:8443/submit",
            "https://evil.example/redirect",
            "https://example.test.evil.com/bad-js-ref",
            "//evil.example/proto-rel",
            "//evil.example/steal",
        ):
            self.assertNotIn(bad, in_scope)
        self.assertTrue(all(e["scope_status"] == "same_origin" for e in inv["endpoints"]))
        oos_statuses = {o["scope_status"] for o in inv["out_of_scope_references"]}
        self.assertIn("external", oos_statuses)
        self.assertIn("authorized_additional_host", oos_statuses)
        self.assertGreater(inv["summary"]["out_of_scope_count"], 0)

    def test_dedup_merges_across_evidence_ids_and_preserves_distinct_controls_and_urls(self):
        observations = [
            {"id": "obs-0001", "tool": "http_request", "url": "https://example.test/", "sha256": "h1"},
            {"id": "obs-0002", "tool": "crawl_page", "url": "https://example.test/", "sha256": "h2"},
            {"id": "obs-0003", "tool": "crawl_page", "url": "https://example.test/other", "sha256": "h3"},
            {"id": "obs-0004", "tool": "tool_error", "url": "https://example.test/", "sha256": "h4"},
        ]
        raw = [
            # Same control + normalized URL, different evidence IDs -> MERGE
            {"check": "hsts_present", "title": "Missing HSTS", "severity": "Medium",
             "evidence_ids": ["obs-0001"], "affected_url": "HTTPS://Example.TEST:443/",
             "classification": "confirmed_observation"},
            {"check": "hsts_present", "title": "Missing HSTS", "severity": "Medium",
             "evidence_ids": ["obs-0002"], "affected_url": "https://example.test/",
             "classification": "confirmed_observation"},
            # Different control on same URL -> KEEP SEPARATE
            {"check": "csp_present", "title": "Missing CSP", "severity": "Medium",
             "evidence_ids": ["obs-0001"], "affected_url": "https://example.test/",
             "classification": "confirmed_observation"},
            # Same control on different URL -> KEEP SEPARATE
            {"check": "hsts_present", "title": "Missing HSTS", "severity": "Medium",
             "evidence_ids": ["obs-0003"], "affected_url": "https://example.test/other",
             "classification": "confirmed_observation"},
            # Equivalent model interpretations with DIFFERENT evidence IDs -> MERGE
            {"title": "Potential session exposure", "severity": "High", "confidence": "high",
             "evidence_ids": ["obs-0001"], "affected_url": "https://example.test/",
             "explanation": "Session issue", "classification": "potential_model_interpretation"},
            {"title": "  potential   session exposure ", "severity": "Low", "confidence": "low",
             "evidence_ids": ["obs-0002"], "affected_url": "https://example.test/",
             "explanation": "Session issue again", "classification": "potential_model_interpretation"},
            # Rejected: no IDs / unknown ID / error-only ID
            {"title": "No evidence", "evidence_ids": [], "classification": "potential_model_interpretation"},
            {"title": "Unknown evidence", "evidence_ids": ["obs-9999"], "classification": "potential_model_interpretation"},
            {"title": "Error-only evidence", "evidence_ids": ["obs-0004"], "classification": "potential_model_interpretation"},
        ]
        retained, _contextual, summary = validate_and_deduplicate_findings(
            raw, observations, {}, _associate_overlapping_interpretations)
        self.assertEqual(summary["duplicates_merged"], 2)
        self.assertEqual(summary["rejected_count"], 3)
        self.assertEqual(len(retained), 4)
        hsts_root = next(f for f in retained if f.get("check") == "hsts_present"
                         and "other" not in f.get("affected_url", ""))
        self.assertEqual(hsts_root["evidence_ids"], ["obs-0001", "obs-0002"])
        self.assertEqual(hsts_root["evidence_hashes"], {"obs-0001": "h1", "obs-0002": "h2"})
        model_f = next(f for f in retained if f["classification"] == "potential_model_interpretation")
        self.assertEqual(model_f["evidence_ids"], ["obs-0001", "obs-0002"])
        self.assertEqual(model_f["evidence_hashes"], {"obs-0001": "h1", "obs-0002": "h2"})
        self.assertEqual(model_f["severity"], "Low")
        reasons = [r["reason"] for r in summary["rejected_findings"]]
        self.assertTrue(any("no evidence" in r for r in reasons))
        self.assertTrue(any("unknown evidence" in r for r in reasons))
        self.assertTrue(any("disallowed" in r for r in reasons))

    def test_finding_nature_classifications_match_actual_finding_types(self):
        observations = [
            {"id": "obs-0001", "tool": "http_request", "url": "https://example.test/", "sha256": "aaa"},
        ]
        raw = [
            {"check": "hsts_present", "severity": "Medium", "title": "HSTS",
             "evidence_ids": ["obs-0001"], "affected_url": "https://example.test/1"},
            {"check": "server_banner", "severity": "Informational", "title": "Server",
             "evidence_ids": ["obs-0001"], "affected_url": "https://example.test/2"},
            {"check": "cert_validation", "severity": "High", "title": "Cert",
             "evidence_ids": ["obs-0001"], "affected_url": "https://example.test/3"},
            {"check": "cookie_host_prefix", "severity": "Medium", "title": "__Host-",
             "evidence_ids": ["obs-0001"], "affected_url": "https://example.test/4"},
            {"check": "referrer_policy", "severity": "Informational", "title": "Referrer",
             "evidence_ids": ["obs-0001"], "affected_url": "https://example.test/5"},
            {"check": "some_future_check", "severity": "Low", "title": "Future",
             "evidence_ids": ["obs-0001"], "affected_url": "https://example.test/6"},
            {"title": "Model lead", "severity": "Medium", "confidence": "high",
             "evidence_ids": ["obs-0001"], "affected_url": "https://example.test/7",
             "classification": "potential_model_interpretation"},
        ]
        retained, _ctx, _sum = validate_and_deduplicate_findings(
            raw, observations, {}, _associate_overlapping_interpretations)
        nature_by_title = {f["title"]: f["finding_nature"] for f in retained}
        self.assertEqual(nature_by_title["HSTS"], "missing_security_control")
        self.assertEqual(nature_by_title["Server"], "information_disclosure")
        self.assertEqual(nature_by_title["Cert"], "certificate_or_crypto_configuration")
        self.assertEqual(nature_by_title["__Host-"], "authentication_or_security_configuration")
        self.assertEqual(nature_by_title["Referrer"], "informational_observation")
        self.assertEqual(nature_by_title["Future"], "unknown_unclassified")
        self.assertEqual(nature_by_title["Model lead"], "potential_vulnerability")

    def test_adaptive_planning_uses_existing_findings_and_respects_critical_budget(self):
        findings = [
            {"check": "cookie_secure", "severity": "Medium",
             "classification": "confirmed_observation",
             "affected_url": "https://example.test/", "evidence_ids": ["obs-0001"]},
            {"check": "cors_wildcard_credentials", "severity": "Low",
             "classification": "confirmed_observation",
             "affected_url": "https://example.test/", "evidence_ids": ["obs-0001"]},
        ]
        brief = build_planning_brief(
            target_url="https://example.test/", mode="comprehensive",
            page_map={"https://example.test/": {"url": "https://example.test/", "evidence_id": "obs-0001", "status": 200}},
            observations=[{"id": "obs-0001", "tool": "http_request", "url": "https://example.test/", "data": {}}],
            findings=findings,
            endpoint_inventory={"endpoints": []},
            activated_skills={},
            iterations_remaining=8, http_requests_remaining=10, pages_remaining=10,
            api_spec_detected=True, api_spec_analyzed=False,
        )
        self.assertEqual(brief["next_priorities"][0]["action"], "inspect_openapi")
        self.assertIn("cookie_secure", brief["already_validated_checks"])
        self.assertEqual(len(brief["unresolved_high_impact_observations"]), 1)
        session_prio = next(p for p in brief["next_priorities"] if p["target"] == "session-security-review")
        self.assertEqual(session_prio["priority"], "medium")

        crit = build_planning_brief(
            target_url="https://example.test/", mode="comprehensive",
            page_map={"https://example.test/": {"url": "https://example.test/", "evidence_id": "obs-0001", "status": 200}},
            observations=[{"id": "obs-0001", "tool": "http_request", "url": "https://example.test/", "data": {}}],
            findings=findings,
            endpoint_inventory={"endpoints": []},
            activated_skills={},
            iterations_remaining=1, http_requests_remaining=0, pages_remaining=0,
            api_spec_detected=True, api_spec_analyzed=False,
        )
        self.assertEqual(crit["next_priorities"][0]["action"], "complete_assessment")
        self.assertNotIn("inspect_openapi", [p["action"] for p in crit["next_priorities"]])


if __name__ == "__main__":
    unittest.main()
