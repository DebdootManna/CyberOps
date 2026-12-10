"""Independent verification regressions for the v0.2.1 priority fixes.

Written by the verifying agent (not Agent 1): adjacent-bypass cases beyond
the original V-xx tests in test_security_*.py, whose expectedFailure markers
were removed only after each flip to unexpected-success was observed
independently. These tests must pass normally and permanently.

Covered: V-01 OmniRoute host parsing, V-03 env-only credentials,
V-06 DNS name validation, V-07 full-record evidence hash,
V-09 exact-host report matching, V-12 lab verification scoping,
V-16 recomputed evidence references, V-18 embedded-IPv4 metadata in lab mode.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cyberops.config import Settings
from cyberops.errors import ProviderError, ValidationError
from cyberops.models import Authorisation, EvidenceRecord, Finding
from cyberops.orchestration.engine import Orchestrator
from cyberops.providers.mock import MockProvider
from cyberops.providers.omniroute import OmniRouteProvider
from cyberops.reporting.report import build_report
from cyberops.skills.registry import SkillRegistry
from cyberops.tools.executor import ToolExecutor
from cyberops.tools.http_security import HttpSecurityTool
from cyberops.tools.passive_recon import PassiveReconTool, _validated_dns_name
from cyberops.tools.tls_analysis import TlsAnalysisTool
from cyberops.validation.target import parse_target, resolve_and_check
from tests.test_security_evidence import expected_full_hash, record_with

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_IP = "93.184.216.34"


class V01OmniRouteVerificationTests(unittest.TestCase):
    def _provider(self, url):
        s = Settings.load(root=ROOT)
        s.omniroute_base_url = url
        s.llm_model = "m"
        return OmniRouteProvider(s, opener=lambda *a, **k: None)

    def test_legitimate_loopback_http_accepted(self):
        for url in ["http://127.0.0.1:20128/v1", "http://[::1]:20128/v1",
                    "http://localhost:20128/v1", "http://LOCALHOST/v1"]:
            self._provider(url)  # must not raise

    def test_lookalikes_userinfo_and_tricks_rejected(self):
        for url in ["http://127.0.0.1.evil.example/v1", "http://127.0.0.1@evil.example/v1",
                    "http://localhost.evil.example/v1", "http://127.0.0.1%09@evil.example/v1",
                    "http://user@127.0.0.1/v1", "http://0177.0.0.1/v1",
                    "http://2130706433/v1", "//127.0.0.1/v1", "http://127.0.0.1./v1"]:
            with self.subTest(url=url), self.assertRaises(ProviderError):
                self._provider(url)

    def test_https_any_host_accepted_by_design(self):
        # Audit-required design: https (any host) or http+exact-loopback.
        self._provider("https://gateway.example/v1")


class V03EnvOnlySecretVerificationTests(unittest.TestCase):
    def test_json_key_and_project_root_ignored_env_key_works(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "configs"
            cfg.mkdir(parents=True)
            (cfg / "default.json").write_text(json.dumps({
                "llm_api_key": "JSON-SECRET", "project_root": "/tmp/evil",
                "llm_model": "json-model-ok"}))
            s = Settings.load(root=Path(tmp))
            self.assertEqual(s.llm_api_key, "")
            self.assertEqual(s.project_root, Path(tmp).resolve())
            self.assertEqual(s.llm_model, "json-model-ok")  # non-secret JSON still loads
            with mock.patch.dict(os.environ, {"CYBEROPS_LLM_API_KEY": "ENV-SECRET"}):
                self.assertEqual(Settings.load(root=Path(tmp)).llm_api_key, "ENV-SECRET")


class V06DnsNameVerificationTests(unittest.TestCase):
    def test_validator_matrix(self):
        for bad in ["-v.example.com", "-f/etc/passwd", "*.example.com", "exa mple.com",
                    "exam_ple.com", "a" * 64 + ".com", "exa\x01mple.com", "", None, 42]:
            self.assertIsNone(_validated_dns_name(bad), repr(bad))
        for good, canon in [("EXAMPLE.COM", "example.com"), ("localhost", "localhost"),
                            (PUBLIC_IP, PUBLIC_IP), ("xn--nxasmq6b.example", "xn--nxasmq6b.example")]:
            self.assertEqual(_validated_dns_name(good), canon)

    def test_dash_cname_target_never_reaches_dns_and_yields_no_lead(self):
        seen = []

        def dns_fn(host, rtype):
            seen.append(host)
            if host == "www.example.com" and rtype == "CNAME":
                return ["-evil.example.net"]
            return []

        def ct_fn(_d):
            return [{"id": 1, "name_value": "www.example.com", "not_before": "2024-01-01T00:00:00",
                     "issuer_name": "CA", "common_name": ""}]

        tool = PassiveReconTool(Settings.load(root=ROOT), dns_fn=dns_fn,
                                rdap_fn=lambda d: {}, ct_fn=ct_fn)
        out = tool.run(parse_target("example.com"), [PUBLIC_IP])
        self.assertFalse([h for h in seen if h.startswith("-")])
        self.assertEqual(out["result"]["leads"], [])  # invalid target is not a dangling lead


class V07EvidenceHashVerificationTests(unittest.TestCase):
    def test_every_security_relevant_field_is_tamper_evident(self):
        rec = record_with()
        original = rec.to_dict()
        self.assertEqual(rec.raw_output_sha256, expected_full_hash(original))
        tampers = [
            lambda d: d.update(run_id="run-evil"),
            lambda d: d.update(capability="tls-security-analysis"),
            lambda d: d.update(contact_tier=3),
            lambda d: d.update(target_validated="https://evil.example/"),
            lambda d: d.update(tool={"name": "evil"}),
            lambda d: d.update(approval={"approved_by": "Mallory", "capabilities": [], "approved_at": "t"}),
            lambda d: d.update(provenance={"source": "api"}),
            lambda d: d.update(resolved_addresses_checked=["169.254.169.254"]),
            lambda d: d["findings"][0].update(severity="Critical"),
            lambda d: d["findings"][0].update(observed="forged"),
            lambda d: d.update(started_at="1970-01-01T00:00:00Z"),
        ]
        for i, mutate in enumerate(tampers):
            tampered = json.loads(json.dumps(original))
            mutate(tampered)
            self.assertNotEqual(rec.raw_output_sha256, expected_full_hash(tampered),
                                f"tamper #{i} must change the hash")

    def test_redaction_still_precedes_hashing(self):
        auth = Authorisation(target_as_supplied="example.com", attester="T")
        rec = EvidenceRecord.start("passive-recon", "example.com", 1, auth, {"name": "t"})
        rec.finish({"note": "SECRETVALUE"}, errors=[],
                   findings=[Finding("c", "SECRETVALUE title", "Low", "b", "o")],
                   redact_terms=["SECRETVALUE"])
        self.assertNotIn("SECRETVALUE", json.dumps(rec.to_dict()))
        self.assertEqual(rec.raw_output_sha256, expected_full_hash(rec.to_dict()))


class V09ExactHostVerificationTests(unittest.TestCase):
    def _orch(self, tmp, ev):
        reg = SkillRegistry(ROOT / "skills"); reg.discover()
        s = Settings.load(root=ROOT)
        s.evidence_dir = str(ev); s.audit_log = str(Path(tmp) / "a.jsonl")
        return Orchestrator(s, reg, provider=MockProvider(), executor=ToolExecutor())

    @staticmethod
    def _ev(run, validated, title):
        return {"run_id": run, "capability": "http-security-analysis",
                "target_validated": validated, "contact_tier": 2,
                "started_at": "2026-01-01T00:00:00Z", "raw_output_sha256": "abc",
                "authorisation": {}, "tool": {},
                "result": {"note": "mentions example.com in prose"},
                "errors": [], "findings": [{"check": "x", "title": title, "severity": "Low",
                                            "severity_basis": "b", "observed": "o",
                                            "evidence_ref": ""}]}

    def test_exact_host_only_case_dot_port_normalised(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp) / "evidence"; ev.mkdir(parents=True)
            cases = {
                "exact": self._ev("r1", "https://example.com/", "EXACT"),
                "case": self._ev("r2", "https://EXAMPLE.COM/", "CASE"),
                "dot": self._ev("r3", "https://example.com./", "DOT"),
                "port": self._ev("r4", "https://example.com:443/", "PORT"),
                "sub": self._ev("r5", "https://sub.example.com/", "SUB"),
                "blob": self._ev("r6", "https://other.org/", "BLOB"),
                "missing": self._ev("r7", "", "MISSING"),
            }
            for name, rec in cases.items():
                (ev / f"{name}.json").write_text(json.dumps(rec))
            out = self._orch(tmp, ev).run_command(
                "Generate a security assessment report for example.com",
                attester="T", attested=True)
            self.assertEqual(sorted(f["title"] for f in out.report["findings"]),
                             ["CASE", "DOT", "EXACT", "PORT"])


class V12LabVerifyScopingVerificationTests(unittest.TestCase):
    CERT = {"subject": "CN=example.com", "issuer": "CN=CA",
            "san": [["DNS", "example.com"]], "not_before": "Jan  1 00:00:00 2026 GMT",
            "not_after": "Jan  1 00:00:00 2099 GMT",
            "signature_algorithm": "sha256WithRSAEncryption",
            "key": {"type": "RSA", "bits": 2048}}

    def test_http_verify_scoped_by_pinned_ip_class(self):
        seen = []

        def fetch(ip, hostname, port, path, method, ua, timeout, verify, cap):
            seen.append(verify)
            return {"status": 200, "headers": [], "body_bytes_counted": 0}

        s = Settings.load(root=ROOT); s.allow_private_lab_targets = True
        HttpSecurityTool(s, fetch=fetch).run(
            parse_target("https://example.com/", allow_path=True), [PUBLIC_IP])
        self.assertTrue(seen[-1], "lab flag must not disable verify for public IPs")
        HttpSecurityTool(s, fetch=fetch).run(
            parse_target("https://localhost/", allow_path=True), ["127.0.0.1"])
        self.assertFalse(seen[-1], "lab flag may skip verify only for private lab IPs")

    def test_tls_validation_scoped_by_pinned_ip_class(self):
        calls = []

        def probe(ip, host, port, mn, mx, verify, timeout):
            calls.append(verify)
            return {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                    "alpn": None, "cert_der_sha256": "x", "cert": dict(self.CERT)}

        s = Settings.load(root=ROOT); s.allow_private_lab_targets = True
        out = TlsAnalysisTool(s, probe=probe).run(parse_target("example.com"), [PUBLIC_IP])
        self.assertEqual(out["result"]["validation_mode"], "system-roots")
        self.assertTrue(any(calls), "verified probe must be attempted for public IPs in lab mode")
        calls.clear()
        out = TlsAnalysisTool(s, probe=probe).run(parse_target("localhost"), ["127.0.0.1"])
        self.assertTrue(out["result"]["validation_mode"].startswith("not-checked"))
        self.assertFalse(any(calls))


class V16EvidenceRefVerificationTests(unittest.TestCase):
    def test_forged_finding_and_lead_refs_recomputed(self):
        rec = record_with()
        d = rec.to_dict()
        d["findings"][0]["evidence_ref"] = "FAKE sha256:deadbeef"
        d["result"]["leads"] = [{"type": "dangling-cname-candidate", "host": "x.example.com",
                                 "evidence_ref": "FAKE sha256:cafef00d"}]
        report = build_report([d], target="example.com")
        expected = f"{d['run_id']} sha256:{d['raw_output_sha256']}"
        self.assertEqual(report["findings"][0]["evidence_ref"], expected)
        self.assertEqual(report["leads"][0]["evidence_ref"], expected)
        self.assertNotIn("deadbeef", json.dumps(report))
        self.assertNotIn("cafef00d", json.dumps(report))


class V18EmbeddedMetadataVerificationTests(unittest.TestCase):
    def _check(self, ip, lab):
        return resolve_and_check(parse_target("example.com"), allow_private_lab=lab,
                                 resolver=lambda h, p: [ip])

    def test_metadata_embedded_forms_blocked_even_in_lab(self):
        for ip in ["::ffff:169.254.169.254", "::ffff:a9fe:a9fe", "64:ff9b::a9fe:a9fe",
                   "2002:a9fe:a9fe::1", "2001:0:a9fe:a9fe:0:0:0:0"]:
            with self.subTest(ip=ip), self.assertRaises(ValidationError):
                self._check(ip, lab=True)

    def test_mapped_loopback_still_lab_usable(self):
        self.assertEqual(self._check("::ffff:127.0.0.1", lab=True), ["::ffff:127.0.0.1"])
        with self.assertRaises(ValidationError):
            self._check("::ffff:127.0.0.1", lab=False)


if __name__ == "__main__":
    unittest.main()
