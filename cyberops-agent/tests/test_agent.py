"""Agent loop tests use only a fake model and an ephemeral loopback web server."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cyberops.agent.core import AssessmentAgent, tool_schemas
from cyberops.agent.lab import LabServer
from cyberops.agent.webtools import AgentBudget, WebTarget, WebsiteTools, _resolve_origin
from cyberops.config import Settings
from cyberops.errors import ProviderError, ValidationError
from cyberops.evidence.store import EvidenceStore
from cyberops.providers.omniroute import OmniRouteProvider
from cyberops.skills.registry import SkillRegistry


APP_ROOT = Path(__file__).resolve().parents[1]
COOKIE_VALUE = "demo-value-never-store"


class ObservationDrivenFakeProvider:
    """A test-only planner that chooses actions from the actual tool results."""

    name = "test-fake"
    model = "test-observation-router"

    @property
    def provider_info(self):
        return {"provider": self.name, "model": self.model}

    def __init__(self):
        self.decisions: list[tuple[str, set[str], set[str]]] = []

    @staticmethod
    def _call_names(messages):
        names, activated = set(), set()
        results = []
        for message in messages:
            if message.get("role") == "assistant":
                for call in message.get("tool_calls", []):
                    function = call.get("function", {})
                    name = function.get("name")
                    names.add(name)
                    if name == "activate_skill":
                        try:
                            activated.add(json.loads(function.get("arguments", "{}"))["skill_id"])
                        except (ValueError, KeyError, TypeError):
                            pass
            elif message.get("role") == "tool":
                try:
                    results.append(json.loads(message.get("content", "{}")))
                except ValueError:
                    pass
        return names, activated, results

    def chat(self, messages, tools=None, tool_choice="auto", timeout=45.0):
        names, activated, results = self._call_names(messages)
        context_text = messages[1]["content"].split("Initial structured context: ", 1)[-1]
        context = json.loads(context_text)
        initial = context["initial_reconnaissance"]
        homepage = next(x for x in initial if x["tool"] == "http_request")
        homepage_id = homepage["id"]
        scripts = [u for result in results for page in result.get("pages", [])
                   for u in page.get("script_urls", [])]
        js_routes = [route for result in results
                     for route in result.get("same_origin_route_references", [])]
        has_session = any(cookie.get("name", "").lower().find("session") >= 0
                          for item in initial if item["tool"] == "http_request"
                          for cookie in item["data"].get("cookies", []))

        if "website-recon" not in activated:
            skill = "website-recon"
            self.decisions.append((skill, set(x["tool"] for x in initial), set()))
            return self._tool("activate_skill", {"skill_id": skill, "reason": "The homepage exposes internal routes."})
        if "crawl_site" not in names:
            return self._tool("crawl_site", {"start_url": context["target"]["url"],
                                               "max_depth": context["budgets"]["max_crawl_depth"],
                                               "max_pages": context["budgets"]["max_pages"],
                                               "reason": "Follow discovered same-origin links within the budget."})
        if scripts and "client-side-security-review" not in activated:
            skill = "client-side-security-review"
            self.decisions.append((skill, {"crawl_site"}, set()))
            return self._tool("activate_skill", {"skill_id": skill, "reason": "Crawling discovered a same-origin JavaScript file."})
        if scripts and "inspect_javascript" not in names:
            return self._tool("inspect_javascript", {"url": scripts[0],
                                                       "reason": "Inspect the discovered script as static text."})
        if js_routes and "api-security-review" not in activated:
            skill = "api-security-review"
            self.decisions.append((skill, {"inspect_javascript"}, set(js_routes)))
            return self._tool("activate_skill", {"skill_id": skill, "reason": "JavaScript contains an API route reference."})
        if "api-security-review" in activated and "inspect_openapi" not in names:
            return self._tool("inspect_openapi", {"reason": "The observed API route justifies checking public API documentation."})
        if has_session and "session-security-review" not in activated:
            skill = "session-security-review"
            self.decisions.append((skill, {"http_request"}, set()))
            return self._tool("activate_skill", {"skill_id": skill, "reason": "A session-like cookie was observed."})
        if "http-security-analysis" not in activated:
            return self._tool("activate_skill", {"skill_id": "http-security-analysis",
                                                  "reason": "Recorded response headers and cookies can be assessed deterministically."})
        if "analyze_security_config" not in names:
            return self._tool("analyze_security_config", {"evidence_id": homepage_id,
                                                          "reason": "Analyze the real homepage response evidence."})
        if "record_potential_finding" not in names:
            return self._tool("record_potential_finding", {
                "title": "Session cookie lacks protective attributes", "severity": "Medium",
                "confidence": "medium", "evidence_ids": [homepage_id],
                "skill_id": "session-security-review",
                "impact": "A script injection or cross-site request could have greater impact if a session cookie is exposed or sent cross-site.",
                "explanation": "The observed session-like cookie lacks Secure, HttpOnly, and SameSite attributes.",
                "remediation": "Set Secure and HttpOnly; choose an explicit SameSite policy.",
                "reason": "The session review can interpret the observed cookie flags."})
        return self._tool("complete_assessment", {"summary": "The observed surface received bounded read-only checks.",
                                                   "limitations": ["Authenticated routes and form submission were not tested."],
                                                   "reason": "The safe checks produced enough evidence for this run."})

    @staticmethod
    def _tool(name, args):
        return {"tool_calls": [{"id": f"test-{name}", "type": "function",
                                 "function": {"name": name, "arguments": json.dumps(args)}}]}


class AgentLoopTests(unittest.TestCase):
    def test_agent_tls_tool_records_certificate_and_protocol_analysis(self):
        calls = []

        def fake_probe(ip, hostname, port, min_version, max_version, verify, timeout):
            calls.append((ip, hostname, port, min_version, max_version, verify, timeout))
            return {
                "version": min_version or "TLSv1.3",
                "cipher": "TLS_AES_128_GCM_SHA256",
                "alpn": "http/1.1",
                "cert_der_sha256": "a" * 64,
                "cert": {
                    "subject": "commonName=127.0.0.1",
                    "issuer": "commonName=CyberOps test CA",
                    "san": [["IP Address", "127.0.0.1"]],
                    "not_before": "Jan 01 00:00:00 2026 GMT",
                    "not_after": "Dec 31 00:00:00 2027 GMT",
                    "signature_algorithm": "sha256WithRSAEncryption",
                    "key": {"type": "RSA", "bits": 2048},
                },
            }

        target = WebTarget("https://127.0.0.1:8443/", "https", "127.0.0.1", 8443, "/")
        tools = WebsiteTools(target, {"127.0.0.1"}, AgentBudget(max_duration_seconds=20),
                             allow_private_lab=True, tls_probe=fake_probe)
        result = tools.inspect_tls()

        self.assertEqual(result["pinned_ip"], "127.0.0.1")
        self.assertEqual(result["handshakes_used"], len(calls))
        self.assertLessEqual(result["handshakes_used"], 6)
        self.assertTrue(result["san_covers_hostname"])
        self.assertTrue(all(call[0] == "127.0.0.1" and call[2] == 8443 for call in calls))
        self.assertEqual(tools.observations[0]["tool"], "inspect_tls")
        self.assertEqual(len(tools.observations[0]["sha256"]), 64)
        self.assertTrue(any(item.get("check") == "tls_version_floor"
                            for item in result["findings"]))

    def test_observation_driven_skills_tools_evidence_and_report(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            settings = Settings.load(root=APP_ROOT)
            settings.project_root = Path(tmp)
            settings.evidence_dir = "data/evidence"
            settings.audit_log = "data/audit.jsonl"
            settings.skills_dir = str(APP_ROOT / "skills")
            registry = SkillRegistry(settings.skills_path())
            discovered = registry.discover()
            provider = ObservationDrivenFakeProvider()
            progress = []
            budget = AgentBudget(max_iterations=16, max_http_requests=32,
                                 max_crawl_depth=2, max_pages=12,
                                 max_duration_seconds=60)
            agent = AssessmentAgent(settings, registry, provider, progress=progress.append,
                                    budget=budget, provider_verified=True)
            report = agent.run(site.url, ["127.0.0.1"], mode="quick",
                               attester="test operator", attested=True,
                               allow_private_lab=True)

            self.assertGreaterEqual(len(discovered), 9)
            self.assertTrue(report["executive_summary"]["agent_completed"])
            self.assertGreaterEqual(report["coverage"]["pages_fetched"], 4)
            self.assertIn("/api/public/items", [x["path"] for x in report["attack_surface"]["api_endpoints"]])
            self.assertTrue({"website-recon", "client-side-security-review",
                             "api-security-review", "session-security-review",
                             "http-security-analysis"}.issubset(
                                 {x["id"] for x in report["skills_activated"]}))
            self.assertTrue(any(x["classification"] == "confirmed_observation" for x in report["findings"]))
            potential = next(x for x in report["findings"]
                             if x["classification"] == "potential_model_interpretation")
            self.assertIn("impact", potential)
            self.assertEqual(potential["skill"], "session-security-review")
            self.assertTrue(potential["evidence_ids"])
            self.assertTrue(any("Crawl progress" in line for line in progress))
            self.assertEqual(site.post_requests, 0)
            self.assertFalse(any(path.startswith("/logout") or path.startswith("/search?")
                                 or path.startswith("/private") for path in site.seen_paths))
            self.assertNotIn(COOKIE_VALUE, json.dumps(report))
            self.assertIn("q", report["attack_surface"]["query_parameter_names"])
            self.assertNotIn("do-not-fetch-this-value", json.dumps(report))
            for kind, path in report["report_paths"].items():
                self.assertTrue(Path(path).is_file(), kind)
            self.assertTrue(EvidenceStore(settings.evidence_path()).verify_run(
                report["aggregate_evidence_ref"]["run_id"]))
            self.assertIn("api-security-review", {skill for skill, _, _ in provider.decisions})
            api_choice = next(x for x in provider.decisions if x[0] == "api-security-review")
            self.assertTrue(any(x.endswith("/api/public/items") for x in api_choice[2]))
            stored = Path(report["report_paths"]["json"]).read_text()
            self.assertNotIn(COOKIE_VALUE, stored)

    def test_loopback_lab_dns_rebinding_to_private_non_loopback_is_refused(self):
        with patch("cyberops.agent.webtools.resolve_checked", return_value=["192.168.1.22"]):
            with self.assertRaisesRegex(ValidationError, "loopback destinations only"):
                _resolve_origin("localhost", 8080, True, 1.0)

    def test_tool_registry_has_no_shell_or_arbitrary_code(self):
        names = {item["function"]["name"] for item in tool_schemas()}
        self.assertNotIn("shell", names)
        self.assertNotIn("python", names)
        self.assertIn("crawl_site", names)
        self.assertIn("record_potential_finding", names)


class OmniRouteReadinessTests(unittest.TestCase):
    def test_inference_rate_limit_saves_partial_evidence(self):
        class LimitedProvider:
            name = "test-fake"
            model = "limited-test-model"
            provider_info = {"provider": name, "model": model}
            timeout = None

            def chat(self, *_args, **kwargs):
                self.timeout = kwargs.get("timeout")
                raise ProviderError("OmniRoute rate limit reached")

        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            settings = Settings.load(root=APP_ROOT)
            settings.project_root = Path(tmp)
            settings.skills_dir = str(APP_ROOT / "skills")
            provider = LimitedProvider()
            registry = SkillRegistry(settings.skills_path())
            registry.discover()
            progress = []
            agent = AssessmentAgent(settings, registry, provider, budget=AgentBudget(max_iterations=2),
                                    progress=progress.append, provider_verified=True)
            report = agent.run(site.url, ["127.0.0.1"], mode="quick",
                               attester="test operator", attested=True, allow_private_lab=True)
            self.assertFalse(report["executive_summary"]["agent_completed"])
            self.assertGreater(provider.timeout, 45.0)
            self.assertIn("Assessment incomplete; partial evidence-backed report saved.", progress)
            self.assertNotIn("Assessment complete; evidence-backed report saved.", progress)
            self.assertTrue(any(x["tool"] == "omniroute_chat"
                                and "rate limit" in x["error"] for x in report["errors_and_inconclusive"]))
            self.assertTrue(Path(report["report_paths"]["json"]).is_file())

    def test_authenticated_model_discovery_and_tool_call_canary(self):
        settings = Settings(omniroute_base_url="http://127.0.0.1:20128/v1",
                            llm_model="chosen-model", llm_api_key="test-only-key")
        requests = []

        class Response:
            def __init__(self, payload):
                self.payload = json.dumps(payload).encode()

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, _limit):
                return self.payload

        def opener(request, timeout):
            requests.append((request, timeout))
            if request.method == "GET":
                return Response({"data": [{"id": "chosen-model", "owned_by": "test"}]})
            return Response({"choices": [{"message": {"tool_calls": [{
                "id": "probe", "function": {"name": "cyberops_readiness_probe",
                                               "arguments": '{"ready":true}'}}]}}]})

        provider = OmniRouteProvider(settings, opener=opener)
        models = provider.connect_and_verify()
        self.assertEqual([item["id"] for item in models], ["chosen-model"])
        self.assertEqual([item[0].method for item in requests], ["GET", "POST"])
        self.assertTrue(all(item[0].headers.get("Authorization") == "Bearer test-only-key"
                            for item in requests))
        self.assertEqual(provider.provider_info["selected_model_metadata"]["id"], "chosen-model")

    def test_omniroute_401_rejected_credentials(self):
        import urllib.error
        from cyberops.errors import ProviderError

        settings = Settings(llm_model="chosen-model", llm_api_key="test-only-key")

        def opener(_request, timeout):
            raise urllib.error.HTTPError(
                "http://127.0.0.1:20128/v1/models", 401, "Unauthorized", {}, None
            )

        provider = OmniRouteProvider(settings, opener=opener)
        with self.assertRaises(ProviderError) as ctx:
            provider.list_models()
        msg = str(ctx.exception)
        self.assertIn("401", msg)
        self.assertIn("credentials", msg.lower())
        self.assertNotIn("test-only-key", msg)

    def test_omniroute_403_access_denied_tier_or_permissions(self):
        import urllib.error
        from cyberops.errors import ProviderError

        settings = Settings(llm_model="chosen-model", llm_api_key="test-only-key")

        def opener(_request, timeout):
            raise urllib.error.HTTPError(
                "http://127.0.0.1:20128/v1/chat/completions", 403, "Forbidden", {}, None
            )

        provider = OmniRouteProvider(settings, opener=opener)
        with self.assertRaises(ProviderError) as ctx:
            provider.chat([{"role": "user", "content": "hi"}])
        msg = str(ctx.exception)
        self.assertIn("403", msg)
        self.assertIn("subscription-tier", msg.lower())
        self.assertNotIn("test-only-key", msg)


if __name__ == "__main__":
    unittest.main()
