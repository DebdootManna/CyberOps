"""v0.2 tests: skill contracts, approval gate, redaction/retention, HTML,
determinism, malformed-input handling. All offline; security controls are
exercised for real (only transports/resolvers/tools are substituted)."""

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from cyberops.config import Settings
from cyberops.errors import SkillError, ToolError
from cyberops.evidence.store import EvidenceStore
from cyberops.models import Finding, canonical_sha256
from cyberops.orchestration.engine import Orchestrator
from cyberops.providers.mock import MockProvider
from cyberops.reporting.html_report import render_html
from cyberops.reporting.report import build_report, render_markdown
from cyberops.sanitize import redact_obj
from cyberops.skills.registry import SkillRegistry
from cyberops.tools.executor import ToolExecutor
from cyberops.tools.http_security import HttpSecurityTool
from cyberops.tools.tls_analysis import TlsAnalysisTool
from cyberops.errors import ValidationError
from cyberops.validation.target import parse_target, resolve_and_check

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = "93.184.216.34"


class FakeTool:
    def __init__(self, capability="passive-recon", tier=1, result_extra=None, observed="obs"):
        self.name = capability
        self.capability = capability
        self.contact_tier = tier
        self.calls = []
        self.result_extra = result_extra or {}
        self.observed = observed

    def run(self, target, resolved):
        self.calls.append((target.hostname, tuple(resolved)))
        return {
            "result": {"not_checked": ["x not checked"], **self.result_extra},
            "findings": [Finding(check="x", title="Example", severity="Low",
                                 severity_basis="test", observed=self.observed,
                                 expected="exp", remediation="fix")],
            "arguments": [target.https_url()],
            "resolved": list(resolved),
        }


def make_orchestrator(tmp, tools_override=None, configure=None):
    registry = SkillRegistry(ROOT / "skills")
    registry.discover()
    settings = Settings.load(root=ROOT)
    settings.evidence_dir = str(Path(tmp) / "evidence")
    settings.audit_log = str(Path(tmp) / "audit.jsonl")
    if configure:
        configure(settings)
    return Orchestrator(settings, registry, provider=MockProvider(),
                        executor=ToolExecutor(), tools_override=tools_override or {})


def write_skill(root: Path, sid: str, manifest: dict, name: str | None = None):
    d = root / sid
    d.mkdir(parents=True)
    (d / "SKILL.md").write_text(
        f"---\nname: {name or sid}\ndescription: Test skill for {sid} purposes here.\n---\n\n# {sid}\nBody text.\n")
    (d / "cyberops.json").write_text(json.dumps(manifest))


class SkillContractTests(unittest.TestCase):
    def test_real_manifests_satisfy_contracts(self):
        registry = SkillRegistry(ROOT / "skills")
        for skill in registry.discover():
            self.assertEqual(skill.manifest.capability, skill.id)
            self.assertTrue(skill.manifest.inputs, skill.id)
            self.assertTrue(skill.manifest.outputs, skill.id)
            if skill.manifest.tool:
                self.assertIn("target", skill.manifest.inputs)

    def test_capability_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_skill(Path(tmp), "bad-skill", {
                "capability": "other", "contact_tier": 1, "tool": "bad-skill",
                "inputs": ["target"], "outputs": ["evidence.record"]})
            with self.assertRaises(SkillError) as cm:
                SkillRegistry(Path(tmp)).discover()
            self.assertIn("must equal skill id", str(cm.exception))

    def test_executable_without_target_input_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_skill(Path(tmp), "bad-skill", {
                "capability": "bad-skill", "contact_tier": 1, "tool": "bad-skill",
                "inputs": ["something"], "outputs": ["evidence.record"]})
            with self.assertRaises(SkillError) as cm:
                SkillRegistry(Path(tmp)).discover()
            self.assertIn("'target'", str(cm.exception))

    def test_tier3_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_skill(Path(tmp), "bad-skill", {
                "capability": "bad-skill", "contact_tier": 3, "tool": "bad-skill",
                "inputs": ["target"], "outputs": ["evidence.record"]})
            with self.assertRaises(SkillError) as cm:
                SkillRegistry(Path(tmp)).discover()
            self.assertIn("Tier 3", str(cm.exception))


class ApprovalGateTests(unittest.TestCase):
    def test_tier2_without_approval_refused_no_contact(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool("tls-security-analysis", tier=2)
            orch = make_orchestrator(tmp, {"tls-security-analysis": fake})
            outcome = orch.assess("tls-security-analysis", "example.com",
                                  attester="T", attested=True)  # approved defaults False
            self.assertTrue(outcome.refused)
            self.assertIn("approval required", outcome.error)
            self.assertEqual(fake.calls, [])
            self.assertIn("approval_refused", (Path(tmp) / "audit.jsonl").read_text())

    def test_tier2_with_approval_runs_and_is_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool("tls-security-analysis", tier=2)
            orch = make_orchestrator(tmp, {"tls-security-analysis": fake})
            outcome = orch.assess("tls-security-analysis", PUBLIC,
                                  attester="Tester", attested=True, approved=True)
            self.assertFalse(outcome.refused)
            self.assertEqual(len(fake.calls), 1)
            approval = outcome.records[0].to_dict()["approval"]
            self.assertEqual(approval["approved_by"], "Tester")
            self.assertEqual(approval["capabilities"], ["tls-security-analysis"])
            self.assertIn("approval_granted", (Path(tmp) / "audit.jsonl").read_text())
            self.assertEqual(outcome.records[0].provenance.get("source"), "local")

    def test_tier_mismatch_between_manifest_and_tool_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool("passive-recon", tier=1)
            orch = make_orchestrator(tmp, {"passive-recon": fake})
            orch.registry._skills["passive-recon"].manifest.contact_tier = 2  # tamper
            outcome = orch.run_command("Perform passive reconnaissance on example.com",
                                       attester="T", attested=True)
            self.assertEqual(fake.calls, [])
            self.assertIn("tier mismatch", outcome.error)

    def test_deny_permission_skill_never_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool("passive-recon", tier=1)
            orch = make_orchestrator(tmp, {"passive-recon": fake})
            orch.registry._skills["passive-recon"].manifest.permission = "deny"
            outcome = orch.run_command("Perform passive reconnaissance on example.com",
                                       attester="T", attested=True)
            self.assertEqual(fake.calls, [])
            self.assertIn("permission=deny", outcome.error)


class MalformedInputTests(unittest.TestCase):
    def test_http_tool_failure_becomes_error_evidence_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            def boom(*a, **k):
                raise ToolError("malformed HTTP status line: 'garbage'")
            tool = HttpSecurityTool(Settings.load(root=ROOT), fetch=boom)
            orch = make_orchestrator(tmp, {"http-security-analysis": tool})
            outcome = orch.assess("http-security-analysis", PUBLIC,
                                  attester="T", attested=True, approved=True)
            self.assertEqual(len(outcome.records), 1)
            self.assertIn("malformed", outcome.records[0].errors[0])
            self.assertIn("malformed", outcome.report_markdown)

    def test_http_headers_sanitised_from_any_transport(self):
        def fetch(*a, **k):
            return {"status": 200,
                    "headers": [("X-Test", "ok\x01\n" + "A" * 3000)],
                    "body_bytes_counted": 0, "alpn": None, "tls_version": None}
        tool = HttpSecurityTool(Settings.load(root=ROOT), fetch=fetch)
        out = tool.run(parse_target("https://example.com/", allow_path=True), [PUBLIC])
        value = out["result"]["final_headers"][0][1]
        self.assertNotIn("\x01", value)
        self.assertNotIn("\n", value)
        self.assertLessEqual(len(value), 512 + len("…[truncated]"))

    def test_tls_cert_fields_sanitised_from_any_probe(self):
        cert = {"subject": "CN=x\nINJECT\x07", "issuer": "CN=CA\x01",
                "san": [["DNS", "example.com\x02"]],
                "not_before": "Jan 1 00:00:00 2026 GMT", "not_after": "Jan 1 00:00:00 2099 GMT",
                "signature_algorithm": "sha256WithRSAEncryption",
                "key": {"type": "RSA", "bits": 2048}}
        def probe(ip, host, port, min_v, max_v, verify, timeout):
            return {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                    "alpn": None, "cert_der_sha256": "x", "cert": dict(cert)}
        tool = TlsAnalysisTool(Settings.load(root=ROOT), probe=probe)
        out = tool.run(parse_target("example.com"), [PUBLIC])
        self.assertNotIn("\n", out["result"]["cert"]["subject"])
        self.assertNotIn("\x01", out["result"]["cert"]["issuer"])
        self.assertNotIn("\x02", out["result"]["cert"]["san"][0][1])


class EvidenceRedactionRetentionTests(unittest.TestCase):
    def test_redaction_applied_before_hashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = FakeTool(result_extra={"note": "leaked SECRET123 here"},
                            observed="the SECRET123 value")
            orch = make_orchestrator(tmp, {"passive-recon": fake},
                                     configure=lambda s: setattr(s, "redaction_terms", ["SECRET123"]))
            outcome = orch.run_command("Perform passive reconnaissance on example.com",
                                       attester="T", attested=True)
            saved = Path(tmp) / "evidence" / f"{outcome.records[0].run_id}.json"
            text = saved.read_text()
            self.assertNotIn("SECRET123", text)
            self.assertIn("[REDACTED]", text)
            data = json.loads(text)
            # V-07 scheme: hash covers the full stored record (minus the
            # hash itself and findings' evidence_ref values).
            payload = {k: v for k, v in data.items() if k != "raw_output_sha256"}
            for _f in payload.get("findings", []):
                _f.pop("evidence_ref", None)
            self.assertEqual(canonical_sha256(payload), data["raw_output_sha256"])

    def test_redact_obj_unit(self):
        self.assertEqual(redact_obj({"a": ["xSECRETy"]}, ["secret"]), {"a": ["x[REDACTED]y"]})
        self.assertEqual(redact_obj({"a": 1}, []), {"a": 1})

    def test_retention_prune_dry_run_and_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            old = Path(tmp) / "run-old.json"; old.write_text("{}")
            new = Path(tmp) / "run-new.json"; new.write_text("{}")
            past = time.time() - 40 * 86400
            os.utime(old, (past, past))
            self.assertEqual(store.prune_older_than(30, apply=False), [old])
            self.assertTrue(old.exists())
            self.assertEqual(store.prune_older_than(30, apply=True), [old])
            self.assertFalse(old.exists()); self.assertTrue(new.exists())
            self.assertEqual(store.prune_older_than(0), [])  # disabled

    def test_audit_failure_is_surfaced_not_silent(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "blocker"
            blocker.write_text("file, not a dir")
            fake = FakeTool()
            def cfg(s):
                s.audit_log = str(blocker / "audit.jsonl")
            orch = make_orchestrator(tmp, {"passive-recon": fake}, configure=cfg)
            outcome = orch.run_command("Perform passive reconnaissance on example.com",
                                       attester="T", attested=True)
            self.assertFalse(outcome.refused)  # evidence still produced...
            self.assertTrue(outcome.audit_errors)  # ...but the audit failure is visible
            self.assertIn("capability_run", outcome.audit_errors)


class ReportingTests(unittest.TestCase):
    def _records(self):
        return [{
            "run_id": "run-test-1", "capability": "http-security-analysis",
            "contact_tier": 2, "started_at": "2026-01-01T00:00:00Z",
            "finished_at": "2026-01-01T00:00:01Z", "tool": {"name": "http-security"},
            "target_validated": "https://example.com/",
            "authorisation": {"attested_by": "T"},
            "findings": [{"check": "hsts_present", "title": "Missing HSTS",
                          "severity": "Medium", "severity_basis": "catalogue",
                          "observed": "<script>alert(1)</script>", "expected": "present",
                          "remediation": "enable", "evidence_ref": "run-test-1 sha256:abc"}],
            "result": {"not_checked": ["body analysis"], "requests_made": 1},
            "errors": [], "raw_output_sha256": "abc123",
        }]

    def test_html_escapes_and_is_self_contained(self):
        report = build_report(self._records(), target="example.com")
        page = render_html(report)
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script", page.lower())
        self.assertIn("Missing HSTS", page)
        self.assertIn("Methodology", page)

    def test_report_is_deterministic(self):
        r1 = build_report(self._records(), assumptions=["a"], target="example.com")
        r2 = build_report(self._records(), assumptions=["a"], target="example.com")
        r1.pop("generated_at"); r2.pop("generated_at")
        self.assertEqual(r1, r2)
        self.assertEqual(render_markdown(r1), render_markdown(r1))
        self.assertIn("Methodology", render_markdown(r1))
        self.assertEqual(r1["methodology"][0]["budgets_observed"], {"requests_made": 1})


class CliV02Tests(unittest.TestCase):
    def test_prune_dry_run_then_apply(self):
        from cyberops.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp) / "evidence"; ev.mkdir()
            old = ev / "run-old.json"; old.write_text("{}")
            past = time.time() - 40 * 86400; os.utime(old, (past, past))
            env = {"CYBEROPS_EVIDENCE_DIR": str(ev), "CYBEROPS_AUDIT_LOG": str(Path(tmp) / "audit.jsonl")}
            with mock.patch.dict(os.environ, env):
                self.assertEqual(main(["prune", "--days", "30"]), 0)
                self.assertTrue(old.exists())  # dry-run deletes nothing
                self.assertEqual(main(["prune", "--days", "30", "--apply"]), 0)
                self.assertFalse(old.exists())

    def test_run_tier2_without_approval_refused_via_cli(self):
        from cyberops.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            env = {"CYBEROPS_EVIDENCE_DIR": str(Path(tmp) / "evidence"),
                   "CYBEROPS_AUDIT_LOG": str(Path(tmp) / "audit.jsonl")}
            with mock.patch.dict(os.environ, env):
                code = main(["run", "--capability", "tls-security-analysis",
                             "--target", PUBLIC, "--attest", "--attester", "T"])
            self.assertEqual(code, 2)  # approval gate: no resolution, no contact


class Nat64LocalUseTests(unittest.TestCase):
    """V-18 residual regression: RFC 6052 NAT64 local-use prefix
    64:ff9b:1::/48 embeds IPv4 in bits 48-79 (e.g. 64:ff9b:1:a9fe:a9fe::
    encodes 169.254.169.254). Lab mode must never permit metadata, while
    loopback/private lab functionality is preserved."""

    def _check(self, ip, lab):
        return resolve_and_check(parse_target("example.com"),
                                 allow_private_lab=lab,
                                 resolver=lambda h, p: [ip])

    def test_nat64_48_metadata_blocked_in_both_modes(self):
        for ip in ["64:ff9b:1:a9fe:a9fe::",   # 169.254.169.254, correct /48 encoding
                   "64:ff9b:1::a9fe:a9fe",    # embeds 0.0.0.0 (unspecified) in /48
                   "64:ff9b::a9fe:a9fe"]:     # well-known /96 metadata
            for lab in (False, True):
                with self.subTest(ip=ip, lab=lab), self.assertRaises(ValidationError):
                    self._check(ip, lab)

    def test_nat64_48_loopback_and_private_lab_usable(self):
        # 127.0.0.1 and 10.0.0.5 encoded in 64:ff9b:1::/48
        self.assertEqual(self._check("64:ff9b:1:7f00:1::", lab=True),
                         ["64:ff9b:1:7f00:1::"])
        self.assertEqual(self._check("64:ff9b:1:a00:5::", lab=True),
                         ["64:ff9b:1:a00:5::"])
        for ip in ["64:ff9b:1:7f00:1::", "64:ff9b:1:a00:5::"]:
            with self.subTest(ip=ip), self.assertRaises(ValidationError):
                self._check(ip, lab=False)

    def test_nat64_48_public_blocked_without_lab(self):
        # 93.184.216.34 encoded in 64:ff9b:1::/48: NAT64 prefixes are
        # blocked destinations outside lab mode (same treatment as /96).
        with self.assertRaises(ValidationError):
            self._check("64:ff9b:1:5db8:d822::", lab=False)
        # In lab mode the embedded public address itself is not a blocked
        # class (consistent with v4-mapped public handling).
        self.assertEqual(self._check("64:ff9b:1:5db8:d822::", lab=True),
                         ["64:ff9b:1:5db8:d822::"])

    def test_unspecified_never_lab_usable(self):
        for ip in ["0.0.0.0", "::"]:
            with self.subTest(ip=ip), self.assertRaises(ValidationError):
                self._check(ip, lab=True)


if __name__ == "__main__":
    unittest.main()
