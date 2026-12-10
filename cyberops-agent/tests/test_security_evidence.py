"""v0.2 security tests — evidence integrity, audit, redaction, reporting.

Offline, temp-dir only. V-xx ids match docs/security/V02SECURITYAUDIT.md.
Expected-failure tests document confirmed defects requiring Agent 1 fixes;
the suite stays green while they are open.
"""

import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from cyberops.audit import AuditLog
from cyberops.config import Settings
from cyberops.evidence.store import EvidenceStore
from cyberops.models import Authorisation, EvidenceRecord, Finding, canonical_sha256
from cyberops.orchestration.engine import Orchestrator
from cyberops.providers.mock import MockProvider
from cyberops.reporting.html_report import render_html
from cyberops.reporting.report import build_report, render_markdown
from cyberops.skills.registry import SkillRegistry
from cyberops.tools.catalogues import http_catalogue
from cyberops.tools.executor import ToolExecutor

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_IP = "93.184.216.34"


def record_with(findings=None, result=None, **finish_kw):
    auth = Authorisation(target_as_supplied="example.com", attester="Tester")
    rec = EvidenceRecord.start("passive-recon", "example.com", 1, auth,
                               {"name": "test-tool"})
    kwargs = {"errors": [],
              "findings": findings or [Finding("c1", "Original title", "Low",
                                               "basis", "observed")],
              "arguments": ["dns example.com"]}
    kwargs.update(finish_kw)
    rec.finish(result or {"observed": "value"}, **kwargs)
    return rec


def expected_full_hash(record_dict):
    """Hash over everything except the hash itself and the evidence_ref
    strings (which embed the hash, so including them would be circular)."""
    payload = {k: v for k, v in record_dict.items() if k != "raw_output_sha256"}
    payload["findings"] = [{kk: vv for kk, vv in f.items() if kk != "evidence_ref"}
                            for f in payload.get("findings", [])]
    return canonical_sha256(payload)


class EvidenceIntegrityTests(unittest.TestCase):
    # V-07 FIXED (v0.2 security pass): hash covers the full record (minus refs/hash).
    def test_hash_covers_findings_authorisation_and_arguments(self):
        rec = record_with()
        original = rec.to_dict()
        self.assertEqual(rec.raw_output_sha256, expected_full_hash(original),
                         "stored hash must be over the full record (minus refs)")
        tampered = json.loads(json.dumps(original))
        tampered["findings"][0]["title"] = "TAMPERED"
        tampered["authorisation"]["attested_by"] = "Mallory"
        tampered["arguments"] = ["evilcmd"]
        self.assertNotEqual(rec.raw_output_sha256, expected_full_hash(tampered),
                            "tampering outside result/errors must change the hash")

    def test_hash_matches_full_record_scheme(self):
        # Updated for V-07 fix: hash is over the full record (minus hash/refs),
        # not just result+errors (pre-fix scheme).
        rec = record_with()
        self.assertEqual(rec.raw_output_sha256, expected_full_hash(rec.to_dict()))

    def test_findings_carry_run_and_hash_citation(self):
        rec = record_with()
        ref = rec.findings[0].evidence_ref
        self.assertIn(rec.run_id, ref)
        self.assertIn(rec.raw_output_sha256, ref)


class EvidenceStoreSecurityTests(unittest.TestCase):
    def _store_with_record(self, tmp):
        store = EvidenceStore(Path(tmp) / "evidence")
        path = store.save(record_with())
        return store, path

    def test_save_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, path = self._store_with_record(tmp)
            self.assertTrue(path.exists())
            loaded = json.loads(path.read_text())
            self.assertEqual(loaded["capability"], "passive-recon")
            self.assertIn(loaded["run_id"], loaded["findings"][0]["evidence_ref"])

    @unittest.expectedFailure  # V-08: load() does not validate run_id -> path traversal outside evidence dir
    def test_load_rejects_path_traversal_run_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp) / "evidence")
            store.directory.mkdir(parents=True)
            Path(tmp, "secret.json").write_text(json.dumps({"outside": True}))
            with self.assertRaises(Exception):
                store.load("../secret")

    def test_prune_dry_run_then_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, path = self._store_with_record(tmp)
            old = time.time() - 40 * 86400
            os.utime(path, (old, old))
            doomed = store.prune_older_than(30, apply=False)
            self.assertIn(path, doomed)
            self.assertTrue(path.exists(), "dry run must not delete")
            removed = store.prune_older_than(30, apply=True)
            self.assertIn(path, removed)
            self.assertFalse(path.exists())

    def test_prune_disabled_at_zero_days(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, path = self._store_with_record(tmp)
            self.assertEqual(store.prune_older_than(0), [])
            self.assertTrue(path.exists())


class RedactionTests(unittest.TestCase):
    def test_configured_terms_redacted_before_hash(self):
        rec = record_with(
            result={"note": "has SECRETVALUE here"},
            findings=[Finding("c1", "t", "Low", "b", "SECRETVALUE observed")],
            arguments=["run SECRETVALUE"],
            redact_terms=["SECRETVALUE"])
        self.assertNotIn("SECRETVALUE", json.dumps(rec.to_dict()))
        self.assertIn("[REDACTED]", rec.result["note"])
        # V-07 scheme: hash over the full (redacted) record, minus hash/refs.
        self.assertEqual(rec.raw_output_sha256, expected_full_hash(rec.to_dict()))

    @unittest.expectedFailure  # V-15: redact_obj also rewrites dict KEYS; a term matching a field name crashes Finding(**dict)
    def test_redaction_term_matching_field_name_does_not_crash(self):
        rec = record_with(findings=[Finding("c1", "t", "Low", "b", "obs")],
                          redact_terms=["title"])
        self.assertEqual(rec.findings[0].title, "t")


class AuditLogSecurityTests(unittest.TestCase):
    def test_unwritable_audit_returns_false_not_silent_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "blocker"
            blocker.write_text("file, not a dir")
            log = AuditLog(blocker / "audit.jsonl")
            self.assertFalse(log.record("test_event", target="example.com"))

    def test_audit_redaction_applied(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            log = AuditLog(path, redaction_terms=["SECRETVALUE"])
            self.assertTrue(log.record("evt", detail="has SECRETVALUE inside"))
            self.assertNotIn("SECRETVALUE", path.read_text())

    def test_orchestrator_surfaces_audit_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "blocker"
            blocker.write_text("file, not a dir")
            registry = SkillRegistry(ROOT / "skills")
            registry.discover()
            settings = Settings.load(root=ROOT)
            settings.evidence_dir = str(Path(tmp) / "evidence")
            settings.audit_log = str(blocker / "audit.jsonl")

            class Fake:
                contact_tier = 1
                name = "fake"

                def run(self, target, resolved):
                    return {"result": {}, "findings": [], "arguments": [],
                            "resolved": list(resolved)}

            orch = Orchestrator(settings, registry, provider=MockProvider(),
                                executor=ToolExecutor(),
                                tools_override={"passive-recon": Fake()})
            out = orch.assess("passive-recon", PUBLIC_IP, attester="T",
                              attested=True, approved=True)
            self.assertTrue(out.audit_errors)


class ReportSecurityTests(unittest.TestCase):
    def _evidence(self, run_id, host, title):
        return {"run_id": run_id, "capability": "http-security-analysis",
                "target_validated": f"https://{host}/", "contact_tier": 2,
                "started_at": "2026-01-01T00:00:00Z", "raw_output_sha256": "abc123",
                "authorisation": {}, "tool": {}, "result": {}, "errors": [],
                "findings": [{"check": "x", "title": title, "severity": "Low",
                              "severity_basis": "b", "observed": "o",
                              "evidence_ref": ""}]}

    def _orchestrator(self, tmp, evidence_dir):
        registry = SkillRegistry(ROOT / "skills")
        registry.discover()
        settings = Settings.load(root=ROOT)
        settings.evidence_dir = str(evidence_dir)
        settings.audit_log = str(Path(tmp) / "audit.jsonl")
        return Orchestrator(settings, registry, provider=MockProvider(),
                            executor=ToolExecutor())

    # V-09 FIXED (v0.2 security pass): exact-host matching on target_validated/target_as_supplied.
    def test_report_only_matches_exact_host_not_substring(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp) / "evidence"
            ev.mkdir(parents=True)
            (ev / "run-a.json").write_text(json.dumps(
                self._evidence("run-a", "example.com", "FORexample")))
            (ev / "run-b.json").write_text(json.dumps(
                self._evidence("run-b", "notexample.com", "FORnotexample")))
            (ev / "run-c.json").write_text(json.dumps(
                self._evidence("run-c", "example.com.evil.com", "FORevildomain")))
            orch = self._orchestrator(tmp, ev)
            out = orch.run_command(
                "Generate a security assessment report for example.com",
                attester="T", attested=True)
            titles = [f["title"] for f in out.report["findings"]]
            self.assertEqual(titles, ["FORexample"])

    @unittest.expectedFailure  # V-10: finding titles from untrusted values enter Markdown unescaped
    def test_markdown_report_neutralises_untrusted_titles(self):
        _checks, findings = http_catalogue(
            200, [("Set-Cookie", "[pwn](https://evil.example/x)=1; Path=/")])
        report = build_report(
            [{"run_id": "r1", "capability": "http-security-analysis",
              "raw_output_sha256": "h", "contact_tier": 2,
              "findings": [f.to_dict() for f in findings],
              "result": {}, "errors": []}], target="example.com")
        markdown = render_markdown(report)
        self.assertNotIn("](https://evil.example", markdown)

    def test_html_report_escapes_untrusted_titles(self):
        _checks, findings = http_catalogue(
            200, [("Set-Cookie", "<script>alert(1)</script>=1; Path=/")])
        report = build_report(
            [{"run_id": "r1", "capability": "http-security-analysis",
              "raw_output_sha256": "h", "contact_tier": 2,
              "findings": [f.to_dict() for f in findings],
              "result": {}, "errors": []}], target="example.com")
        html_out = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;", html_out)

    # V-16 FIXED (v0.2 security pass): build_report recomputes evidence_ref from run_id+hash.
    def test_report_recomputes_evidence_ref_from_record(self):
        forged = self._evidence("run-x", "example.com", "Forged citation")
        forged["findings"][0]["evidence_ref"] = "FAKE sha256:deadbeef"
        report = build_report([forged], target="example.com")
        self.assertNotIn("deadbeef", report["findings"][0]["evidence_ref"])
        self.assertIn("run-x", report["findings"][0]["evidence_ref"])

    def test_empty_evidence_report_is_honest(self):
        report = build_report([], target="example.com")
        self.assertEqual(report["findings"], [])
        self.assertIn("No findings recorded in the supplied evidence.",
                      report["executive_summary"])
        self.assertIn("Not checked", render_markdown(report))


if __name__ == "__main__":
    unittest.main()
