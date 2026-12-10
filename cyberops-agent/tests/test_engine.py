"""Orchestrator policy-gate tests: fake tools record every call."""

import json
import tempfile
import unittest
from pathlib import Path

from cyberops.config import Settings
from cyberops.models import Finding
from cyberops.orchestration.engine import Orchestrator
from cyberops.providers.mock import MockProvider
from cyberops.providers.omniroute import OmniRouteProvider
from cyberops.skills.registry import SkillRegistry
from cyberops.tools.executor import ToolExecutor

ROOT = Path(__file__).resolve().parent.parent


class FakeTool:
    def __init__(self, capability="passive-recon", tier=1):
        self.name = capability
        self.capability = capability
        self.contact_tier = tier
        self.calls = []

    def run(self, target, resolved):
        self.calls.append((target.hostname, tuple(resolved)))
        return {
            "result": {"not_checked": ["example check not done"]},
            "findings": [Finding(check="x", title="Example finding", severity="Low",
                                 severity_basis="test", observed="obs", expected="exp",
                                 remediation="fix")],
            "arguments": [target.https_url()],
            "resolved": list(resolved),
        }


def make_orchestrator(tmp, tools_override=None, provider=None):
    registry = SkillRegistry(ROOT / "skills")
    registry.discover()
    settings = Settings.load(root=ROOT)
    settings.evidence_dir = str(Path(tmp) / "evidence")
    settings.audit_log = str(Path(tmp) / "audit.jsonl")
    return Orchestrator(settings, registry, provider=provider or MockProvider(),
                        executor=ToolExecutor(), tools_override=tools_override or {})


class AttestationTests(unittest.TestCase):
    def test_no_attestation_no_contact(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool()
            orch = make_orchestrator(tmp, {"passive-recon": fake})
            outcome = orch.run_command("Perform passive reconnaissance on example.com")
            self.assertTrue(outcome.refused)
            self.assertIn("Authorisation required", outcome.error)
            self.assertEqual(fake.calls, [])  # zero contact — the core invariant

    def test_attested_run_saves_evidence_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool()
            orch = make_orchestrator(tmp, {"passive-recon": fake})
            outcome = orch.run_command("Perform passive reconnaissance on example.com",
                                       attester="Tester", attested=True)
            self.assertFalse(outcome.refused)
            self.assertEqual(len(fake.calls), 1)
            self.assertEqual(len(outcome.records), 1)
            record = outcome.records[0]
            self.assertTrue(record.raw_output_sha256)
            self.assertEqual(record.findings[0].evidence_ref.split()[0], record.run_id)
            saved = list((Path(tmp) / "evidence").glob("*.json"))
            self.assertEqual(len(saved), 1)
            self.assertIn("Example finding", outcome.report_markdown)
            self.assertIn("Not checked", outcome.report_markdown)
            audit = (Path(tmp) / "audit.jsonl").read_text()
            self.assertIn("capability_run", audit)

    def test_blocked_target_refused_before_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool("tls-security-analysis", tier=2)
            orch = make_orchestrator(tmp, {"tls-security-analysis": fake})
            # 169.254.169.254 is an IP-literal metadata address: blocked even attested+approved.
            # (v0.2: approval gate runs first; with approved=True the SSRF block is what fires.)
            outcome = orch.assess("tls-security-analysis", "169.254.169.254",
                                  attester="Tester", attested=True, approved=True)
            self.assertEqual(fake.calls, [])
            self.assertIn("refusing blocked destination", outcome.error)

    def test_active_request_refused_no_contact(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool()
            orch = make_orchestrator(tmp, {"passive-recon": fake})
            outcome = orch.run_command("Port scan example.com", attester="T", attested=True)
            self.assertTrue(outcome.refused)
            self.assertEqual(fake.calls, [])


class ReportOnlyTests(unittest.TestCase):
    def test_report_only_without_evidence_says_so(self):
        with tempfile.TemporaryDirectory() as tmp:
            orch = make_orchestrator(tmp)
            outcome = orch.run_command("Generate a security assessment report for example.com",
                                       attester="T", attested=True)
            self.assertIn("no evidence found", outcome.error)
            self.assertIn("no evidence records supplied", outcome.report["not_checked"][0])


class ProviderTests(unittest.TestCase):
    def test_mock_suggests(self):
        suggestion = MockProvider().suggest_plan("check the tls certificate")
        self.assertIn("tls-security-analysis", suggestion.capabilities)

    def test_omniroute_shape_with_fake_opener(self):
        settings = Settings.load(root=ROOT)
        settings.llm_model = "test-model"
        settings.llm_api_key = "test-only-key"
        captured = {}

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, size=-1):
                return json.dumps({"choices": [{"message": {"content":
                    '{"capabilities": ["tls-security-analysis"], "target": "example.com"}'}}]}).encode()

        def opener(req, timeout=None):
            captured["url"] = req.full_url
            captured["body"] = json.loads(req.data.decode())
            return FakeResp()

        provider = OmniRouteProvider(settings, opener=opener)
        suggestion = provider.suggest_plan("Analyse TLS for example.com")
        self.assertEqual(suggestion.capabilities, ["tls-security-analysis"])
        self.assertTrue(captured["url"].endswith("/chat/completions"))
        self.assertEqual(captured["body"]["model"], "test-model")
        # The deterministic ceiling holds: provider cannot add executions.
        # (plan_command only — no execution, no resolution, no network.)
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool("http-security-analysis", tier=2)
            orch = make_orchestrator(tmp, {"http-security-analysis": fake}, provider=provider)
            plan = orch.plan_command("Inspect the HTTP headers of example.com")
            self.assertEqual(plan.capabilities, ["http-security-analysis"])
            self.assertIn("not executed", plan.provider_note)
            self.assertEqual(fake.calls, [])

    def test_omniroute_refuses_non_loopback_base(self):
        from cyberops.errors import ProviderError
        settings = Settings.load(root=ROOT)
        settings.omniroute_base_url = "http://evil.example/v1"
        with self.assertRaises(ProviderError):
            OmniRouteProvider(settings, opener=lambda *a, **k: None)


if __name__ == "__main__":
    unittest.main()
