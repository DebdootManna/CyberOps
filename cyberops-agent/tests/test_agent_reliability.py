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
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cyberops.agent.core import AssessmentAgent
from cyberops.agent.core import ProgressEvent
from cyberops.agent.cli import render_progress_sink
from cyberops.agent.lab import LabServer
from cyberops.agent.webtools import AgentBudget
from cyberops.config import Settings
from cyberops.errors import ProviderError
from cyberops.errors import SkillError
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
            self.assertEqual(messages, [])  # structured sink is the sole successful renderer
            agent.event_sink = lambda _event: (_ for _ in ()).throw(RuntimeError("sink down"))
            agent._emit("still running")
            self.assertEqual(len(messages), 1)
            self.assertIn("still running", messages[0])

    def test_one_logical_event_has_one_non_tty_terminal_render(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent, _messages = build_agent(tmp, ScriptedProvider([]))
            agent.event_sink = render_progress_sink
            output = io.StringIO()
            with redirect_stdout(output), patch("cyberops.agent.cli._is_tty", return_value=False):
                agent._emit("safe event")
            self.assertEqual(output.getvalue().splitlines(), ["[AGENT PROGRESS]: safe event"])

    def test_tty_renderer_preserves_single_carriage_return_update(self):
        output = io.StringIO()
        with redirect_stdout(output), patch("cyberops.agent.cli._is_tty", return_value=True):
            render_progress_sink(ProgressEvent("agent_progress", "safe event"))
        self.assertEqual(output.getvalue(), "\r[AGENT PROGRESS]: safe event")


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
    def test_missing_skill_is_activated_before_crawl_dispatch(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            script = [
                crawl("c1", site.url),
                complete(),
            ]
            agent, _p, progress, report = run_agent(script, site.url, tmp)
            self.assertTrue(report["executive_summary"]["agent_completed"])
            blob = json.dumps(report) + "\n".join(progress)
            self.assertNotIn("activate the website-recon skill before using crawl_site", blob)
            self.assertIn("website-recon", [x["id"] for x in report["skills_activated"]])
            self.assertTrue(any(x["tool"] == "crawl_site" for x in report["checks_executed"]))

    def test_active_prerequisite_is_reused_and_multiple_prerequisites_activate(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            script = [
                tc("s1", "activate_skill", {"skill_id": "website-recon", "reason": "recon"}),
                crawl("c1", site.url), complete(),
            ]
            def configure(agent):
                agent._TOOL_SKILLS = dict(agent._TOOL_SKILLS)
                agent._TOOL_SKILLS["crawl_site"] = ("website-recon", "passive-recon")
            agent, _p, _progress, report = run_agent(script, site.url, tmp, customize=configure)
            self.assertIn("crawl_site", [x["tool"] for x in report["checks_executed"]])
            active = {x["id"] for x in report["skills_activated"]}
            self.assertEqual(active, {"website-recon", "passive-recon"})

    def test_unknown_or_failed_skill_activation_does_not_dispatch_tool(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            def configure(agent):
                agent._TOOL_SKILLS = dict(agent._TOOL_SKILLS)
                agent._TOOL_SKILLS["crawl_site"] = ("missing-skill",)
            _agent, _p, _progress, report = run_agent(
                [crawl("c1", site.url), complete()], site.url, tmp, customize=configure)
            self.assertFalse(any(x["tool"] == "crawl_site" and x["outcome"] == "success"
                                 for x in report["checks_executed"]))
            self.assertTrue(any(x.get("classification") == "error" and "missing-skill" in x.get("error", "")
                                for x in report["errors_and_inconclusive"]))

    def test_unknown_skill_activation_is_a_tool_error_and_does_not_activate(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            script = [tc("s1", "activate_skill", {"skill_id": "unknown-skill", "reason": "select skill"}),
                      complete()]
            agent, _provider, _progress, report = run_agent(script, site.url, tmp)
            self.assertNotIn("unknown-skill", {x["id"] for x in report["skills_activated"]})
            self.assertTrue(any(x.get("classification") == "error" and "unknown-skill" in x.get("error", "")
                                for x in report["errors_and_inconclusive"]))

    def test_failed_skill_body_load_prevents_prerequisite_tool_execution(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            def configure(agent):
                original = agent.registry.load_body
                def fail(skill_id):
                    if skill_id == "website-recon":
                        raise SkillError("skill body unavailable")
                    return original(skill_id)
                agent.registry.load_body = fail
            _agent, _provider, _progress, report = run_agent(
                [crawl("c1", site.url), complete()], site.url, tmp, customize=configure)
            self.assertFalse(any(x["tool"] == "crawl_site" and x["outcome"] == "success"
                                 for x in report["checks_executed"]))
            self.assertTrue(any(x.get("classification") == "error" and "skill body unavailable" in x.get("error", "")
                                for x in report["errors_and_inconclusive"]))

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


class CompletionTerminalTests(unittest.TestCase):
    def test_successful_completion_is_terminal_and_report_is_saved_once(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            provider = ScriptedProvider([complete(), complete()])
            agent, progress = build_agent(tmp, provider)
            saves = []
            original_save = agent._save
            def save_once(report):
                saves.append(report["assessment_id"])
                return original_save(report)
            agent._save = save_once
            report = agent.run(site.url, ["127.0.0.1"], mode="quick",
                               attester="test operator", attested=True,
                               allow_private_lab=True)
            self.assertTrue(report["executive_summary"]["agent_completed"])
            self.assertEqual(provider.call_count, 1)
            self.assertEqual(saves, [report["assessment_id"]])
            self.assertTrue(Path(report["report_paths"]["json"]).is_file())

    def test_report_persistence_failure_propagates(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            provider = ScriptedProvider([complete()])
            agent, _progress = build_agent(tmp, provider)

            def boom(report):
                raise OSError("disk full")

            agent._save = boom
            with self.assertRaises(OSError):
                agent.run(site.url, ["127.0.0.1"], mode="quick",
                          attester="test operator", attested=True,
                          allow_private_lab=True)

    def test_loopback_e2e_renders_once_activates_prerequisite_and_saves_one_report(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            provider = ScriptedProvider([crawl("c1", site.url), complete()])
            agent, progress = build_agent(tmp, provider)
            agent.event_sink = render_progress_sink
            save_count = []
            original_save = agent._save
            def save_once(report):
                save_count.append(report["assessment_id"])
                return original_save(report)
            agent._save = save_once
            output = io.StringIO()
            with redirect_stdout(output), patch("cyberops.agent.cli._is_tty", return_value=False):
                report = agent.run(site.url, ["127.0.0.1"], mode="quick",
                                   attester="test operator", attested=True,
                                   allow_private_lab=True)
            visible = output.getvalue()
            self.assertEqual(visible.count("[AGENT PROGRESS]: Action selected: crawl_site"), 1)
            self.assertIn("website-recon", {x["id"] for x in report["skills_activated"]})
            self.assertTrue(any(x["tool"] == "crawl_site" and x["outcome"] == "success"
                                for x in report["checks_executed"]))
            self.assertEqual(provider.call_count, 2)
            self.assertEqual(save_count, [report["assessment_id"]])
            self.assertEqual(progress, [])  # terminal sink handled each structured event

    def test_successful_repeat_completion_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            agent, _messages = build_agent(tmp, ScriptedProvider([]))
            agent.tools = None
            agent._completed = True
            # Guard is checked before tool state is accessed or changed.
            result = agent._dispatch("complete_assessment", {
                "summary": "second request", "limitations": [], "reason": "repeat"}, {})
            self.assertTrue(result["already_completed"])


class _StubTarget:
    url = "https://example.test/"


class _StubTools:
    """Minimal WebsiteTools stand-in for dispatch-level prerequisite tests."""

    def __init__(self):
        self.target = _StubTarget()
        self.executed = []

    def _record(self, tool, url, data):
        return {"id": "obs-stub"}

    def inspect_tls(self):
        self.executed.append("inspect_tls")
        return {"ok": True}


class SkillPrerequisiteEnforcementTests(unittest.TestCase):
    def test_ask_skill_is_required_before_inspect_tls_dispatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent, _messages = build_agent(tmp, ScriptedProvider([]))
            stub = _StubTools()
            agent.tools = stub
            result = agent._dispatch("inspect_tls", {"reason": "inspect the TLS handshake"}, {})
            self.assertFalse(result.get("ok", False))
            self.assertIn("activate the tls-security-analysis skill before using inspect_tls",
                          result["error"]["message"])
            self.assertEqual(stub.executed, [])  # the tool never ran
            # Explicit activation of the ask skill permits the tool dispatch.
            activated = agent._dispatch("activate_skill", {"skill_id": "tls-security-analysis",
                                                           "reason": "review TLS"}, {})
            self.assertIn("skill", activated)
            self.assertIn("instructions", activated)
            self.assertIn("tls-security-analysis", agent.activated)
            result = agent._dispatch("inspect_tls", {"reason": "inspect the TLS handshake"}, {})
            self.assertTrue(result.get("ok", False))
            self.assertEqual(stub.executed, ["inspect_tls"])

    def test_failed_completion_is_rejected_and_does_not_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent, _messages = build_agent(tmp, ScriptedProvider([]))
            agent.tools = _StubTools()
            result = agent._dispatch("complete_assessment", {"reason": "missing summary"}, {})
            self.assertFalse(result.get("ok", False))
            self.assertIn("tool arguments do not match the declared schema",
                          result["error"]["message"])
            self.assertFalse(agent._completed)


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
