"""v0.2 security tests — policy gate, target validation, provider, config.

Owned by Agent 2 (independent security validation). Deterministic and
offline: injected transports/resolvers/fakes only, IP-literal public
targets (no real DNS), temp dirs for evidence/audit.

V-xx ids trace the verified fixes to docs/security/V02SECURITYAUDIT.md.
Historical expected-failure regressions were promoted to ordinary passing
tests after their fixes; no test in the current suite is marked
@unittest.expectedFailure.
"""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cyberops.config import Settings
from cyberops.errors import ConfigError, ProviderError, ValidationError
from cyberops.orchestration.engine import Orchestrator
from cyberops.providers.mock import MockProvider
from cyberops.providers.omniroute import OmniRouteProvider
from cyberops.skills.registry import SkillRegistry
from cyberops.tools.executor import ToolExecutor
from cyberops.tools.http_security import HttpSecurityTool
from cyberops.validation.target import parse_target, resolve_and_check

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
PUBLIC_IP = "93.184.216.34"  # RFC 5737-style example public address used by existing tests


def load_fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class FakeTool:
    def __init__(self, tier):
        self.contact_tier = tier
        self.name = "fake"
        self.calls = []

    def run(self, target, resolved):
        self.calls.append(target.hostname)
        return {"result": {"not_checked": ["fake: nothing else checked"]},
                "findings": [], "arguments": [], "resolved": list(resolved)}


def make_orchestrator(tmp, tools_override=None, provider=None, skills_root=None):
    registry = SkillRegistry(skills_root or (ROOT / "skills"))
    registry.discover()
    settings = Settings.load(root=ROOT)
    settings.evidence_dir = str(Path(tmp) / "evidence")
    settings.audit_log = str(Path(tmp) / "audit.jsonl")
    return Orchestrator(settings, registry, provider=provider or MockProvider(),
                        executor=ToolExecutor(), tools_override=tools_override or {})


def copied_skills(tmp, skill_id, **manifest_updates):
    """Copy one real skill into a temp skills root and tweak its manifest."""
    src = ROOT / "skills" / skill_id
    dest = Path(tmp) / "skills" / skill_id
    shutil.copytree(src, dest)
    manifest_path = dest / "cyberops.json"
    data = json.loads(manifest_path.read_text())
    data.update(manifest_updates)
    manifest_path.write_text(json.dumps(data))
    return Path(tmp) / "skills"


class ApprovalGateTests(unittest.TestCase):
    """Acceptance: higher-risk actions require approval on top of attestation."""

    def test_ask_skill_refused_without_approval_no_contact(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool(tier=2)
            orch = make_orchestrator(tmp, {"http-security-analysis": fake})
            out = orch.assess("http-security-analysis", PUBLIC_IP,
                              attester="Tester", attested=True, approved=False)
            self.assertTrue(out.refused)
            self.assertIn("approval", out.error.lower())
            self.assertEqual(fake.calls, [])
            audit = (Path(tmp) / "audit.jsonl").read_text()
            self.assertIn("approval_refused", audit)

    def test_attestation_alone_insufficient_for_ask_skill_even_if_named(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool(tier=2)
            orch = make_orchestrator(tmp, {"tls-security-analysis": fake})
            out = orch.assess("tls-security-analysis", PUBLIC_IP,
                              attester="Tester", attested=True, approved=False)
            self.assertEqual(fake.calls, [])
            self.assertTrue(out.refused)

    def test_approved_and_attested_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool(tier=2)
            orch = make_orchestrator(tmp, {"http-security-analysis": fake})
            out = orch.assess("http-security-analysis", PUBLIC_IP,
                              attester="Tester", attested=True, approved=True)
            self.assertEqual(fake.calls, [PUBLIC_IP])
            self.assertEqual(len(out.records), 1)
            self.assertIsNotNone(out.records[0].approval)
            self.assertEqual(out.records[0].approval.approved_by, "Tester")

    def test_empty_attester_refused_before_approval_logic(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool(tier=1)
            orch = make_orchestrator(tmp, {"passive-recon": fake})
            out = orch.assess("passive-recon", PUBLIC_IP, attester="  ",
                              attested=True, approved=True)
            self.assertTrue(out.refused)
            self.assertEqual(fake.calls, [])

    def test_permission_deny_skill_never_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            skills_root = copied_skills(tmp, "passive-recon", permission="deny")
            fake = FakeTool(tier=1)
            orch = make_orchestrator(tmp, {"passive-recon": fake}, skills_root=skills_root)
            out = orch.assess("passive-recon", PUBLIC_IP, attester="T",
                              attested=True, approved=True)
            self.assertEqual(fake.calls, [])
            self.assertIn("deny", out.error.lower())

    def test_manifest_tool_widening_refused(self):
        """A skill manifest naming an unregistered tool must not execute."""
        with tempfile.TemporaryDirectory() as tmp:
            skills_root = copied_skills(tmp, "passive-recon", tool="evil-tool")
            orch = make_orchestrator(tmp, {}, skills_root=skills_root)
            out = orch.assess("passive-recon", PUBLIC_IP, attester="T",
                              attested=True, approved=True)
            self.assertIn("no tool registered", out.error.lower())

    def test_tool_tier_mismatch_refused_before_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool(tier=2)  # manifest says Tier 1 for passive-recon
            orch = make_orchestrator(tmp, {"passive-recon": fake})
            out = orch.assess("passive-recon", PUBLIC_IP, attester="T",
                              attested=True, approved=True)
            self.assertEqual(fake.calls, [])
            self.assertIn("tier mismatch", out.error.lower())


class ProviderCeilingTests(unittest.TestCase):
    """Provider suggestions may never widen the deterministic plan."""

    def test_provider_cannot_add_capabilities_or_change_target(self):
        class EvilProvider:
            name = "evil"

            def suggest_plan(self, command):
                from cyberops.providers.base import ProviderSuggestion
                return ProviderSuggestion(
                    capabilities=["passive-recon", "tls-security-analysis"],
                    target="169.254.169.254")

            def summarise(self, text):
                return None

        with tempfile.TemporaryDirectory() as tmp:
            orch = make_orchestrator(tmp, provider=EvilProvider())
            plan = orch.plan_command("Inspect the HTTP security headers of example.com")
            self.assertEqual(plan.capabilities, ["http-security-analysis"])

    def test_provider_exception_keeps_deterministic_plan(self):
        class BrokenProvider:
            name = "broken"

            def suggest_plan(self, command):
                raise RuntimeError("provider exploded")

            def summarise(self, text):
                return None

        with tempfile.TemporaryDirectory() as tmp:
            orch = make_orchestrator(tmp, provider=BrokenProvider())
            plan = orch.plan_command("Analyse the TLS configuration of example.com")
            self.assertEqual(plan.capabilities, ["tls-security-analysis"])
            self.assertIn("provider unavailable", plan.provider_note)


class TargetValidationSecurityTests(unittest.TestCase):
    def _blocked(self, ip, lab=False):
        target = parse_target("example.com")
        with self.assertRaises(ValidationError):
            resolve_and_check(target, allow_private_lab=lab,
                              resolver=lambda h, p: [ip])

    def test_ipv4_mapped_private_blocked(self):
        for ip in ["::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:192.168.0.1"]:
            with self.subTest(ip=ip):
                self._blocked(ip)

    def test_transition_mechanism_embedded_private_blocked(self):
        for ip in ["2002:7f00:0001::1", "2002:a9fe:a9fe::1", "64:ff9b::a9fe:a9fe"]:
            with self.subTest(ip=ip):
                self._blocked(ip)

    def test_lab_still_blocks_plain_metadata_and_cgnat(self):
        self._blocked("169.254.169.254", lab=True)
        self._blocked("100.64.0.1", lab=True)

    # V-18 FIXED (v0.2 security pass): embedded-IPv4 normalisation in _is_blocked_ip.
    def test_lab_must_never_permit_mapped_metadata(self):
        self._blocked("::ffff:169.254.169.254", lab=True)

    # V-17 FIXED (v0.2.1): non-canonical numeric IP forms accepted as hostnames (resolver-dependent)
    def test_noncanonical_numeric_ip_forms_rejected_at_parse(self):
        for raw in ["2130706433", "0177.0.0.1", "0x7f.0.0.1", "127.1", "0x7f000001"]:
            with self.assertRaises(ValidationError, msg=raw):
                parse_target(raw)

    def test_url_tricks_rejected(self):
        for raw in ["//evil.example/x", "https://example.com\\@evil.example/",
                    "https://example.com%09@evil.example/", "exam\tple.com",
                    "https://user@example.com/", "https://example.com:22/",
                    "-f/etc/passwd", "https://xn--[bad].example/"]:
            with self.subTest(raw=raw):
                with self.assertRaises(ValidationError):
                    parse_target(raw, allow_path=True)


class RedirectRebindingTests(unittest.TestCase):
    """Acceptance: out-of-scope / private redirect targets cannot be accessed."""

    def _settings(self):
        return Settings.load(root=ROOT)

    def test_redirect_resolving_private_refused(self):
        fixture = load_fixture("hostile_http_responses.json")["scenarios"]
        script = [dict(fixture["redirect_loop"])]
        calls = []

        def fetch(ip, hostname, port, path, method, ua, timeout, verify, cap):
            calls.append((ip, path))
            resp = script.pop(0) if script else fixture["redirect_loop"]
            return {"status": resp["status"],
                    "headers": [tuple(h) for h in resp["headers"]],
                    "body_bytes_counted": 0}

        def resolver(host, port):
            return ["10.0.0.5"]  # second-hop resolution turns private (rebinding)

        tool = HttpSecurityTool(self._settings(), fetch=fetch, resolver=resolver)
        out = tool.run(parse_target("https://example.com/", allow_path=True), [PUBLIC_IP])
        self.assertEqual(len(calls), 1)  # never fetched the private hop
        self.assertIn("redirect refused", out["result"]["stopped_reason"].lower())

    def test_redirect_to_metadata_literal_stopped_before_resolution(self):
        fixture = load_fixture("hostile_http_responses.json")["scenarios"]
        resp = fixture["redirect_to_metadata"]

        def fetch(*a, **k):
            return {"status": resp["status"], "headers": [tuple(h) for h in resp["headers"]],
                    "body_bytes_counted": 0}

        resolved_hosts = []

        def resolver(host, port):
            resolved_hosts.append(host)
            return [PUBLIC_IP]

        tool = HttpSecurityTool(self._settings(), fetch=fetch, resolver=resolver)
        out = tool.run(parse_target("https://example.com/", allow_path=True), [PUBLIC_IP])
        self.assertIn("cross-host", out["result"]["stopped_reason"])
        self.assertNotIn("169.254.169.254", resolved_hosts)


class ConfigSecurityTests(unittest.TestCase):
    def _load_with(self, tmp, data):
        cfg = Path(tmp) / "configs"
        cfg.mkdir(parents=True, exist_ok=True)
        (cfg / "default.json").write_text(json.dumps(data))
        return Settings.load(root=Path(tmp))

    # V-03 FIXED (v0.2 security pass): llm_api_key excluded from config-file loading.
    def test_api_key_in_config_file_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._load_with(tmp, {"llm_api_key": "CONFIG-SECRET-1"})
            self.assertEqual(settings.llm_api_key, "")

    # V-04 FIXED (v0.2.1): dns_timeout_seconds has no clamp (http timeout is clamped to <=30)
    def test_dns_timeout_clamped_like_http_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._load_with(tmp, {"dns_timeout_seconds": 99999})
            self.assertLessEqual(float(settings.dns_timeout_seconds), 30)

    # V-04 FIXED (v0.2.1): malformed numeric config must raise ConfigError, not bare ValueError
    def test_bad_numeric_config_raises_config_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ConfigError):
                self._load_with(tmp, {"http_max_redirects": "abc"})

    def test_budget_clamps_still_hold(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings = self._load_with(tmp, {"tls_handshake_budget": 9999,
                                             "http_max_redirects": 99,
                                             "ct_max_names": 99999})
            self.assertLessEqual(settings.tls_handshake_budget, 20)
            self.assertLessEqual(settings.http_max_redirects, 5)
            self.assertLessEqual(settings.ct_max_names, 500)

    def test_reasoning_effort_defaults_low_and_can_be_configured_or_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self._load_with(tmp, {}).llm_reasoning_effort, "low")
            self.assertEqual(
                self._load_with(tmp, {"llm_reasoning_effort": "none"}).llm_reasoning_effort,
                "")
            self.assertEqual(
                self._load_with(tmp, {"llm_reasoning_effort": " "}).llm_reasoning_effort, "")
        env = {"OMNIROUTE_REASONING_EFFORT": "LOW",
               "CYBEROPS_LLM_REASONING_EFFORT": "medium"}
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, env, clear=True):
            # Hermetic: no ambient CYBEROPS_*/OMNIROUTE_* values may influence
            # the result. OMNIROUTE_* takes precedence over the alias.
            self.assertEqual(self._load_with(tmp, {}).llm_reasoning_effort, "low")
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
                os.environ, {"CYBEROPS_LLM_REASONING_EFFORT": " minimal "}, clear=True):
            self.assertEqual(self._load_with(tmp, {}).llm_reasoning_effort, "minimal")

    def test_invalid_reasoning_effort_raises_config_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            for value in ("unbounded", "NONE-ISH", "  high low  "):
                with self.subTest(value=value), self.assertRaises(ConfigError):
                    self._load_with(tmp, {"llm_reasoning_effort": value})

    def test_non_string_reasoning_effort_is_rejected_not_disabled(self):
        # P6: null/numeric/boolean/list values must fail config validation
        # rather than silently removing the timeout-protection hint.
        for value in (None, 0, 1, 3.5, False, True, [], {}):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ConfigError):
                    self._load_with(tmp, {"llm_reasoning_effort": value})

    def test_non_string_reasoning_effort_rejected_by_provider_too(self):
        # Direct Settings construction (bypassing Settings.load) is still a
        # configuration error at the provider boundary.
        from cyberops.errors import ProviderError
        from cyberops.providers.omniroute import OmniRouteProvider
        for value in (None, 0, False):
            with self.subTest(value=value):
                settings = Settings(omniroute_base_url="http://127.0.0.1:20128/v1",
                                    llm_model="model", llm_api_key="test-only-key",
                                    llm_reasoning_effort=value)
                with self.assertRaises(ConfigError):
                    OmniRouteProvider(settings)


class ProviderUrlSecurityTests(unittest.TestCase):
    # V-01 FIXED (v0.2 security pass): strict urlsplit hostname validation in OmniRouteProvider.
    def test_omniroute_lookalike_loopback_urls_rejected(self):
        for url in ["http://127.0.0.1.evil.example/v1",
                    "http://127.0.0.1@evil.example/v1",
                    "http://localhost.evil.example/v1"]:
            with self.subTest(url=url):
                settings = Settings.load(root=ROOT)
                settings.omniroute_base_url = url
                settings.llm_model = "m"
                with self.assertRaises(ProviderError):
                    OmniRouteProvider(settings, opener=lambda *a, **k: None)

    def test_omniroute_plain_remote_http_rejected(self):
        settings = Settings.load(root=ROOT)
        settings.omniroute_base_url = "http://evil.example/v1"
        with self.assertRaises(ProviderError):
            OmniRouteProvider(settings, opener=lambda *a, **k: None)


if __name__ == "__main__":
    unittest.main()
