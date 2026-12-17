"""Final-release tests: CVSS advisory, evidence verification, CORS checks,
local-NAT64 metadata residual (V-18 family). Offline, temp-dir only."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from cyberops.config import Settings
from cyberops.errors import ToolError, ValidationError
from cyberops.evidence.store import EvidenceStore
from cyberops.models import verify_evidence_dict
from cyberops.tools.catalogues import http_catalogue
from cyberops.tools.cvss_advisory import build_vector
from cyberops.validation.target import parse_target, resolve_and_check

ROOT = Path(__file__).resolve().parent.parent
FULL_METRICS = {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N",
                "VC": "H", "VI": "N", "VA": "N", "SC": "N", "SI": "N", "SA": "N"}
DESC = "Unauthenticated remote attacker crosses trust boundary to read confidential records"


class CvssToolTests(unittest.TestCase):
    def test_builds_canonical_vector_and_link(self):
        out = build_vector(FULL_METRICS, DESC)
        self.assertEqual(out["vector"], "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N")
        self.assertTrue(out["calculator_url"].endswith(out["vector"]))
        self.assertFalse(out["numeric_score_computed"])
        self.assertNotIn("score", {k for k in out if k != "numeric_score_computed"})

    def test_missing_or_invalid_metric_refused(self):
        with self.assertRaises(ToolError):
            build_vector({k: v for k, v in FULL_METRICS.items() if k != "AV"}, DESC)
        bad = dict(FULL_METRICS, AV="Z")
        with self.assertRaises(ToolError):
            build_vector(bad, DESC)

    def test_hardening_only_description_refused(self):
        with self.assertRaises(ToolError):
            build_vector(FULL_METRICS, "missing header")

    def test_assumed_metrics_recorded_and_validated(self):
        out = build_vector(FULL_METRICS, DESC, assumed=["SC", "SI", "SA"])
        self.assertEqual(out["assumed_metrics"], ["SC", "SI", "SA"])
        with self.assertRaises(ToolError):
            build_vector(FULL_METRICS, DESC, assumed=["XX"])


class CvssCliTests(unittest.TestCase):
    def _run_cvss(self, tmp, extra=None):
        from cyberops.cli import main
        argv = ["cvss", "--description", DESC, "--attester", "Tester"]
        for k, v in FULL_METRICS.items():
            argv += [f"--{k.lower()}", v]
        argv += extra or []
        env = {"CYBEROPS_EVIDENCE_DIR": str(Path(tmp) / "evidence"),
               "CYBEROPS_AUDIT_LOG": str(Path(tmp) / "audit.jsonl")}
        buf = io.StringIO()
        with mock.patch.dict(os.environ, env), redirect_stdout(buf):
            code = main(argv)
        return code, buf.getvalue(), Path(tmp)

    def test_cli_builds_vector_and_evidence_verifies(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = self._run_cvss(tmp)
            self.assertEqual(code, 0)
            self.assertIn("CVSS:4.0/AV:N/AC:L", out)
            self.assertIn("first.org/cvss/calculator/4.0#CVSS:4.0/", out)
            self.assertIn("No numeric score is computed", out)
            files = list((Path(tmp) / "evidence").glob("*.json"))
            self.assertEqual(len(files), 1)
            data = json.loads(files[0].read_text())
            self.assertEqual(data["capability"], "cvss-scoring-advisory")
            self.assertTrue(verify_evidence_dict(data))
            self.assertIn("cvss_vector_built", (Path(tmp) / "audit.jsonl").read_text())


class EvidenceVerifyTests(unittest.TestCase):
    def test_verify_command_detects_tamper(self):
        from cyberops.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            env = {"CYBEROPS_EVIDENCE_DIR": str(Path(tmp) / "evidence"),
                   "CYBEROPS_AUDIT_LOG": str(Path(tmp) / "audit.jsonl")}
            # Build a record directly through the store (no network tools).
            from tests.test_security_evidence import record_with
            store = EvidenceStore(Path(tmp) / "evidence")
            path = store.save(record_with())
            run_id = path.stem
            with mock.patch.dict(os.environ, env), redirect_stdout(io.StringIO()) as buf:
                self.assertEqual(main(["verify", run_id]), 0)
                self.assertIn("VALID", buf.getvalue())
            data = json.loads(path.read_text())
            data["findings"][0]["title"] = "TAMPERED"
            path.write_text(json.dumps(data))
            with mock.patch.dict(os.environ, env), redirect_stdout(io.StringIO()) as buf:
                self.assertEqual(main(["verify", run_id]), 1)
                self.assertIn("INVALID", buf.getvalue())
            with self.assertRaises(Exception):
                store.load("../secret")


class CorsCatalogueTests(unittest.TestCase):
    def test_wildcard_with_credentials_is_low_and_not_claimed_exploitable(self):
        # CORS-01: no Origin was sent and browsers block credentialed
        # wildcard reads, so this is a configuration observation only.
        _c, findings = http_catalogue(200, [
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true")])
        f = [x for x in findings if x.check == "cors_wildcard_credentials"]
        self.assertEqual(len(f), 1); self.assertEqual(f[0].severity, "Low")
        self.assertIn("not established", f[0].title)
        self.assertIn("Origin header sent: no", f[0].observed)

    def test_wildcard_alone_informational_specific_origin_observed_only(self):
        _c, findings = http_catalogue(200, [("Access-Control-Allow-Origin", "*")])
        self.assertEqual([x.severity for x in findings if x.check == "cors_allow_origin_wildcard"], ["Informational"])
        checks, findings2 = http_catalogue(200, [("Access-Control-Allow-Origin", "https://app.example.com")])
        self.assertFalse([x for x in findings2 if x.check.startswith("cors")])
        self.assertTrue(any(c["check"] == "cors_allow_origin" for c in checks))

    def test_absent_cors_is_not_a_finding(self):
        _c, findings = http_catalogue(200, [])
        self.assertFalse([x for x in findings if x.check.startswith("cors")])


class LocalNat64VerificationTests(unittest.TestCase):
    def test_local_use_nat64_metadata_blocked_in_lab(self):
        for ip in ["64:ff9b:1:a9fe:a9fe::", "64:ff9b:1::a9fe:a9fe"]:
            with self.subTest(ip=ip), self.assertRaises(ValidationError):
                resolve_and_check(parse_target("example.com"), allow_private_lab=True,
                                  resolver=lambda h, p, ip=ip: [ip])


if __name__ == "__main__":
    unittest.main()
