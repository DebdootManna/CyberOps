"""Agent-loop reliability regressions (v0.2.1 follow-up fixes).

P1 duplicate-action signature consumed on failed dispatch; P1 single
transient provider timeout terminating the assessment; P2 multiple
activate_skill calls per turn rejected; P3 lab disconnect tracebacks.
All offline: scripted providers + the loopback LabServer only.
"""

from __future__ import annotations

import io
import json
import tempfile
import time
import unittest
import urllib.error
from contextlib import redirect_stderr
from pathlib import Path

from cyberops.agent.core import AssessmentAgent
from cyberops.agent.core import ProgressEvent
from cyberops.agent.lab import LabServer
from cyberops.agent.webtools import AgentBudget
from cyberops.config import Settings
from cyberops.errors import ProviderError
from cyberops.providers.omniroute import OmniRouteProvider
from cyberops.skills.registry import SkillRegistry

APP_ROOT = Path(__file__).resolve().parents[1]


def tc(cid, name, args):
    return {"tool_calls": [{"id": cid, "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)}}]}


def complete(cid="done"):
    return tc(cid, "complete_assessment",
              {"summary": "done", "limitations": [], "reason": "coverage complete"})


class ScriptedProvider:
    name = "test-scripted"
    model = "test-model"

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
        if not self.script:
            raise AssertionError("scripted provider ran out of responses (test bug)")
        item = self.script.pop(0)
        if callable(item):
            item = item(messages)
        if isinstance(item, Exception):
            raise item
        return item


class ProgressEventTests(unittest.TestCase):
    def test_structured_progress_event_is_sanitized_and_sink_failure_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent, messages = build_agent(tmp, ScriptedProvider([]))
            events = []
            agent.event_sink = events.append
            agent._emit("starting\nAuthorization: Bearer hidden")
            self.assertEqual(len(events), 1)
            self.assertIsInstance(events[0], ProgressEvent)
            self.assertEqual(events[0].name, "agent_progress")
            self.assertNotIn("Bearer hidden", events[0].detail)
            self.assertIn("[AGENT PROGRESS]", messages[0])
            agent.event_sink = lambda _event: (_ for _ in ()).throw(RuntimeError("sink down"))
            agent._emit("still running")


def build_agent(tmp, provider, *, duration=30):
    settings = Settings.load(root=APP_ROOT)
    settings.project_root = Path(tmp)
    settings.evidence_dir = "data/evidence"
    settings.audit_log = "data/audit.jsonl"
    settings.skills_dir = str(APP_ROOT / "skills")
    registry = SkillRegistry(settings.skills_path())
    registry.discover()
    progress = []
    budget = AgentBudget(max_iterations=8, max_http_requests=30,
                         max_crawl_depth=2, max_pages=8,
                         max_duration_seconds=duration)
    agent = AssessmentAgent(settings, registry, provider, progress=progress.append,
                            budget=budget, provider_verified=True)
    agent._provider_retry_backoff = 0.0
    agent._rate_limit_backoff = 0.0
    return agent, progress


def run_agent(script, site_url, tmp, *, duration=30, customize=None):
    provider = ScriptedProvider(script)
    agent, progress = build_agent(tmp, provider, duration=duration)
    if customize:
        customize(agent)
    report = agent.run(site_url, ["127.0.0.1"], mode="quick",
                       attester="test operator", attested=True,
                       allow_private_lab=True)
    return agent, provider, progress, report


def crawl(cid, url, depth=1):
    return tc(cid, "crawl_site", {"start_url": url, "max_depth": depth,
                                  "max_pages": 4, "reason": "follow same-origin links"})


class SignatureRecoveryTests(unittest.TestCase):
    def test_failed_crawl_missing_skill_then_activate_then_same_crawl_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            script = [
                crawl("c1", site.url),
                tc("c2", "activate_skill", {"skill_id": "website-recon", "reason": "need recon"}),
                crawl("c3", site.url),
                complete(),
            ]
            agent, _p, progress, report = run_agent(script, site.url, tmp)
            self.assertTrue(report["executive_summary"]["agent_completed"])
            blob = json.dumps(report) + "\n".join(progress)
            self.assertNotIn("duplicate action refused", blob)
            self.assertIn("activate the website-recon skill before using crawl_site", blob)
            self.assertTrue(any(x["tool"] == "crawl_site" for x in report["checks_executed"]))

    def test_successful_action_repeat_still_refused(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            script = [
                tc("c1", "activate_skill", {"skill_id": "website-recon", "reason": "recon"}),
                crawl("c2", site.url),
                crawl("c3", site.url),
                complete(),
            ]
            _a, _p, progress, report = run_agent(script, site.url, tmp)
            self.assertTrue(any("duplicate action refused" in str(x.get("error", ""))
                                for x in report["errors_and_inconclusive"]))
            crawls = [x for x in report["evidence"] if x["tool"] == "crawl_site"]
            self.assertEqual(len(crawls), 1)  # second identical crawl never executed


class ProviderRetryTests(unittest.TestCase):
    TRANSIENT = staticmethod(lambda: ProviderError("OmniRoute request failed or timed out", transient=True))

    def test_timeout_then_success_same_messages_no_tool_duplication(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            agent, provider, _prog, report = run_agent(
                [self.TRANSIENT(), complete()], site.url, tmp)
            self.assertTrue(report["executive_summary"]["agent_completed"])
            self.assertEqual(provider.call_count, 2)
            self.assertEqual(provider.snapshots[0], provider.snapshots[1])
            self.assertFalse(any(x["tool"] == "omniroute_chat"
                                 for x in report["errors_and_inconclusive"]))

    def test_two_consecutive_timeouts_stop_with_partial_report(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _a, provider, progress, report = run_agent(
                [self.TRANSIENT(), self.TRANSIENT()], site.url, tmp)
            self.assertEqual(provider.call_count, 2)  # exactly one retry
            self.assertFalse(report["executive_summary"]["agent_completed"])
            self.assertTrue(Path(report["report_paths"]["json"]).is_file())
            self.assertTrue(any(x["tool"] == "omniroute_chat" and "timed out" in x["error"]
                                for x in report["errors_and_inconclusive"]))
            evidence_file = Path(report["report_paths"]["json"]).parent / "evidence.json"
            observations = json.loads(evidence_file.read_text())
            chat_obs = [o for o in observations if o["tool"] == "omniroute_chat"]
            self.assertEqual(len(chat_obs), 1)
            self.assertTrue(chat_obs[0]["data"]["retry_attempted"])
            self.assertTrue(chat_obs[0]["data"]["transient"])

    def test_permanent_statuses_not_retried(self):
        # 429 and 502/503/504 are excluded: availability failures are transient
        # (one bounded retry); other status failures remain permanent.
        for status in (500, 402, 403, 401):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as tmp, LabServer() as site:
                err = ProviderError(f"HTTP {status}: provider failure", status=status)
                _a, provider, _p, report = run_agent([err], site.url, tmp)
                self.assertEqual(provider.call_count, 1)
                self.assertFalse(report["executive_summary"]["agent_completed"])

    def test_deadline_exhaustion_prevents_retry(self):
        # AgentBudget clamps duration to >=15s, so make backoff exceed any
        # remaining budget: the retry decision must refuse (no second call).
        class ImmediateTimeoutProvider(ScriptedProvider):
            def chat(self, messages, tools=None, tool_choice="auto", timeout=45.0):
                self.call_count += 1
                self.snapshots.append(json.loads(json.dumps(messages)))
                raise ProviderError("OmniRoute request failed or timed out", transient=True)

        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            provider = ImmediateTimeoutProvider([])
            agent, _prog = build_agent(tmp, provider, duration=15)
            agent._provider_retry_backoff = 100.0  # exceeds the whole remaining budget
            report = agent.run(site.url, ["127.0.0.1"], mode="quick",
                               attester="test operator", attested=True,
                               allow_private_lab=True)
            self.assertEqual(provider.call_count, 1)
            self.assertFalse(report["executive_summary"]["agent_completed"])
            self.assertTrue(Path(report["report_paths"]["json"]).is_file())

    def test_omniroute_error_classification(self):
        settings = Settings(llm_model="m", llm_api_key="test-only-key")

        def timeout_opener(_req, timeout=None):
            raise TimeoutError("timed out")

        with self.assertRaises(ProviderError) as ctx:
            OmniRouteProvider(settings, opener=timeout_opener).chat([{"role": "user", "content": "hi"}])
        self.assertTrue(ctx.exception.transient)

        for code in (402, 403):
            def http_opener(_req, timeout=None, code=code):
                raise urllib.error.HTTPError("http://127.0.0.1:20128/v1/chat/completions",
                                             code, "err", {}, None)
            with self.subTest(code=code), self.assertRaises(ProviderError) as ctx:
                OmniRouteProvider(settings, opener=http_opener).chat([{"role": "user", "content": "hi"}])
            self.assertFalse(ctx.exception.transient)
            self.assertEqual(ctx.exception.status, code)


class MultiActivateTests(unittest.TestCase):
    SKILLS = ["website-recon", "http-security-analysis", "tls-security-analysis",
              "passive-recon", "session-security-review"]

    def test_multiple_valid_activations_one_turn_all_associated(self):
        seen = {}

        def second_turn(messages):
            results = [m for m in messages if m.get("role") == "tool"]
            seen["ids"] = [m["tool_call_id"] for m in results]
            seen["contents"] = {m["tool_call_id"]: json.loads(m["content"]) for m in results}
            return complete()

        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            calls = [{"id": f"c{i+1}", "type": "function",
                      "function": {"name": "activate_skill",
                                   "arguments": json.dumps({"skill_id": s, "reason": "relevant"})}}
                     for i, s in enumerate(self.SKILLS)]
            agent, _p, _prog, report = run_agent(
                [{"tool_calls": calls}, second_turn], site.url, tmp)
            self.assertTrue(report["executive_summary"]["agent_completed"])
            self.assertEqual(seen["ids"], [f"c{i+1}" for i in range(5)])
            self.assertTrue(all("error" not in c for c in seen["contents"].values()))
            self.assertEqual({x["id"] for x in report["skills_activated"]}, set(self.SKILLS))
            self.assertEqual(set(agent.activated), set(self.SKILLS))

    def test_invalid_skill_alongside_valid_reported_individually(self):
        seen = {}

        def second_turn(messages):
            results = {m["tool_call_id"]: json.loads(m["content"])
                       for m in messages if m.get("role") == "tool"}
            seen.update(results)
            return complete()

        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            calls = [
                {"id": "c1", "type": "function", "function": {"name": "activate_skill",
                 "arguments": json.dumps({"skill_id": "website-recon", "reason": "r"})}},
                {"id": "c2", "type": "function", "function": {"name": "activate_skill",
                 "arguments": json.dumps({"skill_id": "no-such-skill", "reason": "r"})}},
                {"id": "c3", "type": "function", "function": {"name": "activate_skill",
                 "arguments": json.dumps({"skill_id": "http-security-analysis", "reason": "r"})}},
            ]
            agent, _p, _prog, report = run_agent(
                [{"tool_calls": calls}, second_turn], site.url, tmp)
            self.assertTrue(report["executive_summary"]["agent_completed"])
            self.assertNotIn("error", seen["c1"])
            self.assertIn("error", seen["c2"])
            self.assertNotIn("error", seen["c3"])
            self.assertEqual(set(agent.activated), {"website-recon", "http-security-analysis"})

    def test_one_assessment_action_per_turn_preserved(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            script = [
                {"tool_calls": [
                    {"id": "c1", "type": "function", "function": {"name": "activate_skill",
                     "arguments": json.dumps({"skill_id": "website-recon", "reason": "r"})}},
                    crawl("c2", site.url)["tool_calls"][0],
                    crawl("c3", site.url, depth=2)["tool_calls"][0],
                ]},
                complete(),
            ]
            _a, _p, _prog, report = run_agent(script, site.url, tmp)
            self.assertTrue(any("only one tool action is executed per model turn" in str(x.get("error", ""))
                                for x in report["errors_and_inconclusive"]))
            self.assertEqual(len([x for x in report["evidence"] if x["tool"] == "crawl_site"]), 1)


class LabDisconnectLoggingTests(unittest.TestCase):
    def test_expected_disconnects_suppressed_unexpected_not(self):
        with LabServer() as site:
            for exc in (ConnectionResetError("reset by peer"), BrokenPipeError("broken pipe")):
                buf = io.StringIO()
                try:
                    raise exc
                except Exception:
                    with redirect_stderr(buf):
                        site.server.handle_error(None, ("127.0.0.1", 1))
                self.assertEqual(buf.getvalue(), "", type(exc).__name__)
            buf = io.StringIO()
            try:
                raise ValueError("boom-unexpected")
            except Exception:
                with redirect_stderr(buf):
                    site.server.handle_error(None, ("127.0.0.1", 1))
            self.assertIn("boom-unexpected", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
