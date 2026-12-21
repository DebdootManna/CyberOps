"""Pre-live adversarial, agent-loop, and reporting tests using deterministic mocks."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cyberops.agent.core import AssessmentAgent
from cyberops.agent.webtools import AgentBudget, validate_target
from cyberops.config import Settings
from cyberops.errors import ProviderError, ValidationError
from cyberops.skills.registry import SkillRegistry


class _ScriptedProvider:
    name = "omniroute"
    model = "scripted-test-model"
    provider_info = {"provider": "omniroute", "model": "scripted-test-model"}

    def __init__(self, responses: list[dict | Exception]):
        self._responses = list(responses)
        self.calls: list[list[dict]] = []

    def connect_and_verify(self, planning_tools=None):
        return [{"id": self.model}]

    def chat(self, messages, tools=None, tool_choice="auto", timeout=45.0):
        self.calls.append(json.loads(json.dumps(messages)))
        if not self._responses:
            return {"content": "done"}
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _tool_call(call_id: str, name: str, args: dict | str) -> dict:
    return {
        "tool_calls": [{
            "id": call_id,
            "type": "function",
            "function": {
                "name": name,
                "arguments": args if isinstance(args, str) else json.dumps(args),
            },
        }]
    }


class PreLiveAgentLoopTests(unittest.TestCase):
    def _make_agent(self, tmpdir: Path, provider, *, max_iterations: int = 5) -> AssessmentAgent:
        settings = Settings(
            project_root=tmpdir,
            evidence_dir=str(tmpdir / "evidence"),
            audit_log=str(tmpdir / "audit.jsonl"),
            skills_dir=str(Path(__file__).resolve().parents[2] / "skills"),
            llm_model="scripted-test-model",
            llm_api_key="secret-test-key-12345",
            redaction_terms=["secret-test-key-12345", "TOP_SECRET_TOKEN"],
        )
        registry = SkillRegistry(settings.skills_path())
        budget = AgentBudget(max_iterations=max_iterations, max_http_requests=10, max_duration_seconds=30)
        return AssessmentAgent(
            settings, registry, provider,
            progress=lambda _msg: None, budget=budget, provider_verified=True,
        )

    def test_loop_observes_tool_results_activates_skill_and_completes(self):
        with tempfile.TemporaryDirectory() as td:
            provider = _ScriptedProvider([
                _tool_call("c1", "activate_skill", {"skill_id": "http-security-analysis", "reason": "select skill"}),
                _tool_call("c2", "unknown_tool_xyz", {"reason": "test unknown"}),
                _tool_call("c3", "http_request", "{not-valid-json"),
                _tool_call("c4", "complete_assessment", {"summary": "done", "limitations": [], "reason": "finish"}),
            ])
            agent = self._make_agent(Path(td), provider)
            with patch("cyberops.agent.core.validate_target", return_value=(
                type("T", (), {"url": "https://example.test/", "origin": "https://example.test", "host": "example.test", "scheme": "https", "port": 443})(),
                {"example.test"}, ["93.184.216.34"],
            )), patch.object(AssessmentAgent, "_bootstrap", lambda self, t, r: self.tools._record("http_get", t.url, {"status": 200, "body": "ok"})):
                report = agent.run("https://example.test/", ["example.test"], mode="quick", attester="tester", attested=True)

            self.assertTrue(agent._completed)
            self.assertEqual(len(provider.calls), 4)
            # Second call must include the tool result from activate_skill
            tool_msgs_call2 = [m for m in provider.calls[1] if m.get("role") == "tool"]
            self.assertEqual(len(tool_msgs_call2), 1)
            self.assertEqual(tool_msgs_call2[0]["name"], "activate_skill")
            # Unknown tool and invalid JSON were both returned as tool errors without crashing
            tool_msgs_call4 = [m for m in provider.calls[3] if m.get("role") == "tool"]
            self.assertTrue(any("unknown_tool_xyz" == m["name"] for m in tool_msgs_call4))

    def test_iteration_budget_and_partial_report_on_provider_error(self):
        with tempfile.TemporaryDirectory() as td:
            provider = _ScriptedProvider([
                _tool_call("c1", "activate_skill", {"skill_id": "website-recon", "reason": "r1"}),
                ProviderError("HTTP 429: quota exhausted"),
            ])
            agent = self._make_agent(Path(td), provider, max_iterations=4)
            with patch("cyberops.agent.core.validate_target", return_value=(
                type("T", (), {"url": "https://example.test/", "origin": "https://example.test", "host": "example.test", "scheme": "https", "port": 443})(),
                {"example.test"}, ["93.184.216.34"],
            )), patch.object(AssessmentAgent, "_bootstrap", lambda self, t, r: self.tools._record("http_get", t.url, {"status": 200})):
                report = agent.run("https://example.test/", ["example.test"], mode="quick", attester="tester", attested=True)

            self.assertFalse(agent._completed)
            self.assertIn("429", report.get("provider_error", "") or json.dumps(report))
            self.assertNotIn("secret-test-key-12345", json.dumps(report))


class PreLiveAdversarialSecurityTests(unittest.TestCase):
    def test_blocks_ipv4_mapped_ipv6_and_loopback_when_private_lab_disabled(self):
        with patch("cyberops.agent.webtools.socket.getaddrinfo", return_value=[
            (10, 1, 6, "", ("::ffff:127.0.0.1", 443, 0, 0)),
        ]):
            with self.assertRaises(ValidationError):
                validate_target("https://rebind.example.test/", ["rebind.example.test"], allow_private_lab=False)

    def test_blocks_out_of_scope_host_and_wildcards(self):
        with self.assertRaises(ValidationError):
            validate_target("https://example.test/", ["*.example.test"], allow_private_lab=False)
        with self.assertRaises(ValidationError):
            validate_target("https://other.example.test/", ["example.test"], allow_private_lab=False)


if __name__ == "__main__":
    unittest.main()
