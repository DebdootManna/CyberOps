"""Provider diagnostics and inference-failure regressions.

These tests are fully offline: fake openers stand in for OmniRoute and a
scripted provider stands in for the model. They cover the incident shape
where an authenticated readiness probe succeeds and a later inference
request hangs until the client-side timeout, plus the HTTP/transport error
classes that must remain distinguishable in evidence and reports.
"""

from __future__ import annotations

import io
import json
import socket
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from pathlib import Path

from cyberops.agent.cli import _announce_provider
from cyberops.agent.core import AssessmentAgent
from cyberops.agent.lab import LabServer
from cyberops.agent.webtools import AgentBudget
from cyberops.config import Settings
from cyberops.errors import ProviderError
from cyberops.providers.omniroute import OmniRouteProvider
from cyberops.sanitize import sanitize_diagnostic
from cyberops.skills.registry import SkillRegistry

APP_ROOT = Path(__file__).resolve().parents[1]
CHAT_URL = "http://127.0.0.1:20128/v1/chat/completions"


class FakeResponse:
    def __init__(self, payload=None, *, raw: bytes | None = None):
        self._raw = raw if raw is not None else json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit=-1):
        return self._raw


def provider_with(opener, *, model="test-model", key="test-only-key") -> OmniRouteProvider:
    settings = Settings(omniroute_base_url="http://127.0.0.1:20128/v1",
                        llm_model=model, llm_api_key=key)
    return OmniRouteProvider(settings, opener=opener)


def http_error_opener(code, body=None, headers=None):
    def opener(_request, timeout=None):
        fp = io.BytesIO(json.dumps(body).encode()) if body is not None else None
        raise urllib.error.HTTPError(CHAT_URL, code, "error", headers or {}, fp)
    return opener


class TransportFailureClassificationTests(unittest.TestCase):
    def classify(self, opener):
        with self.assertRaises(ProviderError) as ctx:
            provider_with(opener).chat([{"role": "user", "content": "hi"}], timeout=12.5)
        return ctx.exception

    def test_client_timeout_is_transient_and_named(self):
        exc = self.classify(lambda _r, timeout=None: (_ for _ in ()).throw(TimeoutError("timed out")))
        self.assertEqual(exc.category, "client_timeout")
        self.assertTrue(exc.transient)
        self.assertIn("timed out", str(exc))
        self.assertIn("12.5s", str(exc))
        self.assertIn("client-side", str(exc))

    def test_connection_refused(self):
        exc = self.classify(lambda _r, timeout=None: (_ for _ in ()).throw(
            ConnectionRefusedError(61, "Connection refused")))
        self.assertEqual(exc.category, "connection_refused")
        self.assertTrue(exc.transient)

    def test_connection_reset(self):
        exc = self.classify(lambda _r, timeout=None: (_ for _ in ()).throw(
            ConnectionResetError(54, "Connection reset by peer")))
        self.assertEqual(exc.category, "connection_reset")
        self.assertTrue(exc.transient)

    def test_dns_failure(self):
        exc = self.classify(lambda _r, timeout=None: (_ for _ in ()).throw(
            urllib.error.URLError(socket.gaierror(-2, "Name or service not known"))))
        self.assertEqual(exc.category, "dns_failure")
        self.assertTrue(exc.transient)

    def test_url_error_wrapped_connection_refused(self):
        exc = self.classify(lambda _r, timeout=None: (_ for _ in ()).throw(
            urllib.error.URLError(ConnectionRefusedError(61, "Connection refused"))))
        self.assertEqual(exc.category, "connection_refused")
        self.assertTrue(exc.transient)

    def test_generic_connectivity_failure_has_no_exception_text(self):
        exc = self.classify(lambda _r, timeout=None: (_ for _ in ()).throw(
            urllib.error.URLError("host secretly at /private/path unreachable")))
        self.assertEqual(exc.category, "connectivity_failure")
        self.assertTrue(exc.transient)
        self.assertNotIn("secretly", str(exc))


class HttpFailureClassificationTests(unittest.TestCase):
    CASES = [
        (401, "authentication_failed"),
        (402, "billing_exhausted"),
        (403, "permission_restricted"),
        (429, "rate_limited"),
        (500, "upstream_server_error"),
        (503, "upstream_server_error"),
        (418, "http_error"),
    ]

    def test_statuses_are_permanent_and_categorized(self):
        for code, category in self.CASES:
            with self.subTest(code=code):
                opener = http_error_opener(code, {"error": {"message": f"upstream says {code}"}})
                with self.assertRaises(ProviderError) as ctx:
                    provider_with(opener).chat([{"role": "user", "content": "hi"}])
                exc = ctx.exception
                self.assertEqual(exc.category, category)
                self.assertEqual(exc.status, code)
                # 429 is the one transient HTTP status (one bounded retry).
                self.assertEqual(exc.transient, code == 429)
                self.assertIn(str(code), str(exc))
                self.assertEqual(exc.detail, f"upstream says {code}")

    def test_401_and_403_keep_actionable_messages(self):
        with self.assertRaises(ProviderError) as ctx:
            provider_with(http_error_opener(401)).chat([{"role": "user", "content": "hi"}])
        self.assertIn("credentials", str(ctx.exception).lower())
        with self.assertRaises(ProviderError) as ctx:
            provider_with(http_error_opener(403)).chat([{"role": "user", "content": "hi"}])
        self.assertIn("subscription-tier", str(ctx.exception).lower())

    def test_error_headers_are_never_included(self):
        opener = http_error_opener(
            403, {"error": {"message": "restricted"}},
            headers={"Authorization": "Bearer sk-omni-topsecret", "X-Trace": "abc"})
        with self.assertRaises(ProviderError) as ctx:
            provider_with(opener).chat([{"role": "user", "content": "hi"}])
        rendered = str(ctx.exception) + ctx.exception.detail
        self.assertNotIn("topsecret", rendered)
        self.assertNotIn("Authorization", rendered)

    def test_error_body_credentials_are_redacted(self):
        opener = http_error_opener(500, {"error": {
            "message": "bad key Bearer sk-omni-supersecret123\nsecond line api_key=abc999"}})
        with self.assertRaises(ProviderError) as ctx:
            provider_with(opener).chat([{"role": "user", "content": "hi"}])
        detail = ctx.exception.detail
        self.assertNotIn("supersecret123", detail)
        self.assertNotIn("abc999", detail)
        self.assertNotIn("\n", detail)
        self.assertIn("[REDACTED]", detail)


class InvalidResponseTests(unittest.TestCase):
    def chat_with(self, response):
        return provider_with(lambda _r, timeout=None: response).chat(
            [{"role": "user", "content": "hi"}])

    def test_invalid_json(self):
        with self.assertRaises(ProviderError) as ctx:
            self.chat_with(FakeResponse(raw=b"<html>not json</html>"))
        self.assertEqual(ctx.exception.category, "invalid_response")

    def test_non_object_json(self):
        with self.assertRaises(ProviderError) as ctx:
            self.chat_with(FakeResponse([1, 2, 3]))
        self.assertEqual(ctx.exception.category, "invalid_response")

    def test_error_payload_without_choices(self):
        with self.assertRaises(ProviderError) as ctx:
            self.chat_with(FakeResponse({"error": {"message": "model exploded"}}))
        self.assertEqual(ctx.exception.category, "provider_error")
        self.assertEqual(ctx.exception.detail, "model exploded")

    def test_missing_choices(self):
        with self.assertRaises(ProviderError) as ctx:
            self.chat_with(FakeResponse({"model": "m"}))
        self.assertEqual(ctx.exception.category, "invalid_model_response")

    def test_empty_choices(self):
        with self.assertRaises(ProviderError) as ctx:
            self.chat_with(FakeResponse({"choices": []}))
        self.assertEqual(ctx.exception.category, "invalid_model_response")

    def test_missing_assistant_message(self):
        with self.assertRaises(ProviderError) as ctx:
            self.chat_with(FakeResponse({"choices": [{}]}))
        self.assertEqual(ctx.exception.category, "invalid_model_response")

    def test_malformed_tool_calls_shape(self):
        with self.assertRaises(ProviderError) as ctx:
            self.chat_with(FakeResponse({"choices": [{"message": {"tool_calls": "nope"}}]}))
        self.assertEqual(ctx.exception.category, "tool_call_protocol_error")

    def test_tool_call_response_is_returned_and_serving_model_recorded(self):
        call = {"id": "c1", "type": "function",
                "function": {"name": "lookup_dns", "arguments": '{"reason":"inventory"}'}}
        opener = lambda _r, timeout=None: FakeResponse(
            {"model": "served/upstream-model",
             "choices": [{"message": {"tool_calls": [call]}}]})
        provider = provider_with(opener)
        message = provider.chat([{"role": "user", "content": "hi"}],
                                tools=[{"type": "function", "function": {"name": "lookup_dns",
                                                                         "parameters": {"type": "object"}}}])
        self.assertEqual(message["tool_calls"], [call])
        self.assertEqual(provider.last_served_model, "served/upstream-model")


class ReadinessThenInferenceFailureTests(unittest.TestCase):
    """The reported incident shape: readiness succeeds, the next call hangs."""

    def test_readiness_success_then_inference_timeout(self):
        calls = []

        def opener(request, timeout=None):
            calls.append((request.method, request.full_url, timeout))
            if request.method == "GET":
                return FakeResponse({"data": [{"id": "auto", "owned_by": "combo",
                                               "context_length": 1048576}]})
            if len(calls) == 2:  # readiness canary
                return FakeResponse({"model": "openai/gpt-oss-20b", "choices": [{"message": {
                    "tool_calls": [{"id": "probe", "function": {
                        "name": "cyberops_readiness_probe",
                        "arguments": '{"ready":true}'}}]}}]})
            raise TimeoutError("upstream never answered")

        provider = provider_with(opener, model="auto")
        models = provider.connect_and_verify()
        self.assertEqual([item["id"] for item in models], ["auto"])
        self.assertTrue(provider.is_routing_combo)
        self.assertEqual(provider.last_served_model, "openai/gpt-oss-20b")

        with self.assertRaises(ProviderError) as ctx:
            provider.chat([{"role": "user", "content": "next turn"}], timeout=90.0)
        self.assertEqual(ctx.exception.category, "client_timeout")
        self.assertTrue(ctx.exception.transient)
        self.assertEqual(provider.last_served_model, "")  # reset per request


def tc(cid, name, args):
    return {"tool_calls": [{"id": cid, "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)}}]}


def complete(cid="done"):
    return tc(cid, "complete_assessment",
              {"summary": "done", "limitations": [], "reason": "coverage complete"})


class ScriptedProvider:
    name = "omniroute-scripted"
    model = "auto"
    last_served_model = ""

    @property
    def provider_info(self):
        return {"provider": self.name, "model": self.model}

    def __init__(self, script):
        self.script = list(script)
        self.snapshots = []
        self.call_count = 0

    def chat(self, messages, tools=None, tool_choice="auto", timeout=45.0):
        self.call_count += 1
        self.snapshots.append(json.loads(json.dumps(messages)))
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def build_agent(tmp, provider, *, duration=30):
    settings = Settings.load(root=APP_ROOT)
    settings.project_root = Path(tmp)
    settings.evidence_dir = "data/evidence"
    settings.audit_log = "data/audit.jsonl"
    settings.skills_dir = str(APP_ROOT / "skills")
    registry = SkillRegistry(settings.skills_path())
    registry.discover()
    progress = []
    budget = AgentBudget(max_iterations=8, max_http_requests=30, max_crawl_depth=2,
                         max_pages=8, max_duration_seconds=duration)
    agent = AssessmentAgent(settings, registry, provider, progress=progress.append,
                            budget=budget, provider_verified=True)
    agent._provider_retry_backoff = 0.0
    agent._rate_limit_backoff = 0.0
    return agent, progress


def transient(category="client_timeout", detail=""):
    return ProviderError(
        "OmniRoute request timed out after 90s with no response (client-side timeout)",
        transient=True, category=category, detail=detail)


class AgentLoopFailureEvidenceTests(unittest.TestCase):
    def test_timeout_then_success_preserves_conversation(self):
        provider = ScriptedProvider([transient(), complete()])
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            agent, progress = build_agent(tmp, provider)
            report = agent.run(site.url, ["127.0.0.1"], mode="quick",
                               attester="test operator", attested=True,
                               allow_private_lab=True)
        self.assertTrue(report["executive_summary"]["agent_completed"])
        self.assertEqual(provider.call_count, 2)
        self.assertEqual(provider.snapshots[0], provider.snapshots[1])
        self.assertTrue(any("client_timeout" in line and "retrying once" in line
                            for line in progress))
        self.assertIsNone(report["provider_failure"])

    def test_two_timeouts_record_category_and_stop_without_mock_fallback(self):
        provider = ScriptedProvider([transient(detail="upstream hung"),
                                     transient(detail="upstream hung again")])
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            agent, _progress = build_agent(tmp, provider, duration=300)
            report = agent.run(site.url, ["127.0.0.1"], mode="quick",
                               attester="test operator", attested=True,
                               allow_private_lab=True)
            evidence = json.loads((Path(report["report_paths"]["json"]).parent /
                                   "evidence.json").read_text())
            markdown = Path(report["report_paths"]["markdown"]).read_text()
            html_report = Path(report["report_paths"]["html"]).read_text()
        self.assertFalse(report["executive_summary"]["agent_completed"])
        self.assertEqual(provider.call_count, 2)  # exactly one retry, then stop
        self.assertEqual(report["provider"]["provider"], "omniroute-scripted")
        failure = report["provider_failure"]
        self.assertEqual(failure["category"], "client_timeout")
        self.assertEqual(failure["attempts"], 2)
        self.assertTrue(failure["retry_attempted"])
        self.assertEqual(failure["timeout_seconds"], 90.0)
        chat_obs = [o for o in evidence if o["tool"] == "omniroute_chat"]
        self.assertEqual(len(chat_obs), 1)
        self.assertEqual(chat_obs[0]["data"]["detail"], "upstream hung again")
        self.assertTrue(any(x.get("category") == "client_timeout"
                            for x in report["errors_and_inconclusive"]))
        self.assertIn("client\\_timeout", markdown)
        self.assertIn("Provider failure", html_report)
        self.assertIn("client_timeout", html_report)

    def test_permanent_failure_is_not_retried(self):
        provider = ScriptedProvider([
            ProviderError("HTTP 429: OmniRoute rate limit reached", status=429,
                          category="rate_limited")])
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            agent, _progress = build_agent(tmp, provider)
            report = agent.run(site.url, ["127.0.0.1"], mode="quick",
                               attester="test operator", attested=True,
                               allow_private_lab=True)
        self.assertEqual(provider.call_count, 1)
        self.assertEqual(report["provider_failure"]["status"], 429)
        self.assertEqual(report["provider_failure"]["category"], "rate_limited")


class StartupDiagnosticsTests(unittest.TestCase):
    def test_combo_note_and_probe_serving_model_are_printed(self):
        provider = provider_with(lambda *_a, **_k: None, model="auto")
        provider._selected_model_metadata = {"id": "auto", "owned_by": "combo"}
        provider.last_served_model = "openai/gpt-oss-20b"
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            _announce_provider(provider, [{"id": "auto"}])
        output = buffer.getvalue()
        self.assertIn("routing combo", output)
        self.assertIn("openai/gpt-oss-20b", output)

    def test_direct_model_has_no_combo_note(self):
        provider = provider_with(lambda *_a, **_k: None, model="gpt-x")
        provider._selected_model_metadata = {"id": "gpt-x", "owned_by": "openai"}
        provider.last_served_model = "gpt-x"
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            _announce_provider(provider, [{"id": "gpt-x"}])
        self.assertNotIn("routing combo", buffer.getvalue())


class RateLimitRetryTests(unittest.TestCase):
    def test_429_is_transient_with_parsed_retry_after(self):
        opener = http_error_opener(429, {"error": {"message":
            "Rate limit reached. Please try again in 36.3675s. (reset after 37s)"}})
        with self.assertRaises(ProviderError) as ctx:
            provider_with(opener).chat([{"role": "user", "content": "hi"}])
        self.assertTrue(ctx.exception.transient)
        self.assertEqual(ctx.exception.category, "rate_limited")
        self.assertAlmostEqual(ctx.exception.retry_after_seconds, 36.3675)

    def test_429_retry_after_header_takes_precedence(self):
        opener = http_error_opener(429, {"error": {"message": "slow down"}},
                                   headers={"Retry-After": "17"})
        with self.assertRaises(ProviderError) as ctx:
            provider_with(opener).chat([{"role": "user", "content": "hi"}])
        self.assertEqual(ctx.exception.retry_after_seconds, 17.0)

    def test_429_then_success_same_conversation(self):
        err = ProviderError("HTTP 429: OmniRoute rate limit reached", status=429,
                            category="rate_limited", transient=True,
                            retry_after_seconds=0.0)
        provider = ScriptedProvider([err, complete()])
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            agent, progress = build_agent(tmp, provider)
            report = agent.run(site.url, ["127.0.0.1"], mode="quick",
                               attester="test operator", attested=True,
                               allow_private_lab=True)
        self.assertTrue(report["executive_summary"]["agent_completed"])
        self.assertEqual(provider.call_count, 2)
        self.assertEqual(provider.snapshots[0], provider.snapshots[1])
        self.assertTrue(any("rate_limited" in line and "retrying once" in line
                            for line in progress))

    def test_two_rate_limits_stop_after_one_retry(self):
        err = ProviderError("HTTP 429: OmniRoute rate limit reached", status=429,
                            category="rate_limited", transient=True,
                            retry_after_seconds=0.0)
        provider = ScriptedProvider([err, err])
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            agent, _progress = build_agent(tmp, provider, duration=300)
            report = agent.run(site.url, ["127.0.0.1"], mode="quick",
                               attester="test operator", attested=True,
                               allow_private_lab=True)
        self.assertEqual(provider.call_count, 2)
        self.assertFalse(report["executive_summary"]["agent_completed"])
        self.assertEqual(report["provider_failure"]["category"], "rate_limited")
        self.assertEqual(report["provider_failure"]["attempts"], 2)


class DiagnosticSanitizationTests(unittest.TestCase):
    def test_credentials_and_controls_are_removed(self):
        text = sanitize_diagnostic(
            "Authorization: Bearer sk-omni-abcdef123456\n"
            "api_key=plain-secret password: hunter2 token=abc", 300)
        self.assertNotIn("abcdef123456", text)
        self.assertNotIn("plain-secret", text)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("abc", text.replace("[REDACTED]", ""))
        self.assertNotIn("\n", text)

    def test_length_is_capped(self):
        self.assertLessEqual(len(sanitize_diagnostic("x" * 5000, 120)), 120 + len("…[truncated]"))


if __name__ == "__main__":
    unittest.main()
