"""EVID-03: every recorded observation must be individually hash-verifiable.

The canonical hash is computed once, after the evidence content is final.
Callers may mutate their own dictionaries without changing recorded bytes, and
derived fields (for example ``evidence_id_analysis``) are added before hashing.
Offline only: loopback LabServer and scripted providers stand in for target and
model; no external target or provider is contacted.
"""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from cyberops.agent.lab import LabServer
from cyberops.agent.webtools import AgentBudget, WebTarget, WebsiteTools
from cyberops.config import Settings
from cyberops.models import observation_sha256, verify_observation_hashes

APP_ROOT = Path(__file__).resolve().parents[1]


def tc(cid, name, args):
    return {"tool_calls": [{"id": cid, "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)}}]}


def complete(summary="done"):
    return tc("done", "complete_assessment",
              {"summary": summary, "limitations": [], "reason": "coverage decision"})


def context(messages):
    return json.loads(messages[1]["content"].split("Initial structured context: ", 1)[1])


def target_url(messages):
    return context(messages)["target"]["url"]


def homepage_evidence_id(messages):
    return next(x["id"] for x in context(messages)["initial_reconnaissance"]
                if x["tool"] == "http_request")


class ScriptedProvider:
    name = "omniroute-scripted"
    model = "test-model"
    last_served_model = ""

    @property
    def provider_info(self):
        return {"provider": self.name, "model": self.model}

    def __init__(self, script):
        self.script = list(script)
        self.call_count = 0

    def chat(self, messages, tools=None, tool_choice="auto", timeout=45.0,
             reasoning_effort=None):
        self.call_count += 1
        item = self.script.pop(0)
        if callable(item):
            item = item(messages)
        if isinstance(item, Exception):
            raise item
        return item


def run_agent(script, site_url, tmp, mode="quick"):
    provider = ScriptedProvider(script)
    settings = Settings.load(root=APP_ROOT)
    settings.project_root = Path(tmp)
    settings.evidence_dir = "data/evidence"
    settings.audit_log = "data/audit.jsonl"
    settings.skills_dir = str(APP_ROOT / "skills")
    from cyberops.skills.registry import SkillRegistry
    registry = SkillRegistry(settings.skills_path())
    registry.discover()
    from cyberops.agent.core import AssessmentAgent
    from cyberops.agent.webtools import AgentBudget
    budget = AgentBudget(max_iterations=20, max_http_requests=100, max_crawl_depth=4,
                         max_pages=50, max_duration_seconds=300)
    agent = AssessmentAgent(settings, registry, provider, progress=lambda _m: None,
                            budget=budget, provider_verified=True)
    agent._provider_retry_backoff = 0.0
    agent._rate_limit_backoff = 0.0
    report = agent.run(site_url, ["127.0.0.1"], mode=mode,
                       attester="test operator", attested=True,
                       allow_private_lab=True)
    return agent, provider, report


class ObservationHashHelperTests(unittest.TestCase):
    def test_helper_verifies_every_observation_type_and_detects_tampering(self):
        samples = [
            ("http_request", {"status": 200, "headers": [["Server", "Lab"]]}),
            ("analyze_security_config", {"evidence_id": "obs-0001",
                                          "evidence_id_analysis": "obs-0002",
                                          "findings": [{"title": "missing HSTS"}]}),
            ("record_potential_finding", {"classification": "potential_model_interpretation",
                                           "evidence_ids": ["obs-0001"],
                                           "skill_id": "website-recon"}),
            ("inspect_openapi", {"found": True, "routes": [{"path": "/api"}]}),
            ("omniroute_chat", {"error": "timeout", "transient": True}),
        ]
        for tool, data in samples:
            with self.subTest(tool=tool):
                item = {"id": "obs-0001", "tool": tool,
                        "timestamp": "2026-12-21T00:00:00Z", "url": "https://example.invalid/",
                        "data": data}
                item["sha256"] = observation_sha256(item)
                self.assertEqual(verify_observation_hashes([item]), [])
                tampered = copy.deepcopy(item)
                tampered["data"]["tampered"] = True
                self.assertEqual(verify_observation_hashes([tampered]), ["obs-0001"])
                stripped = copy.deepcopy(item)
                stripped.pop("sha256")
                self.assertEqual(verify_observation_hashes([stripped]), ["obs-0001"])

    def test_malformed_evidence_is_never_reported_as_verified(self):
        self.assertNotEqual(verify_observation_hashes({"not": "a list"}), [])
        self.assertNotEqual(verify_observation_hashes([{"id": "obs-1"}]), [])
        self.assertNotEqual(verify_observation_hashes(["not-a-dict"]), [])


class RecordedEvidenceSnapshotTests(unittest.TestCase):
    @staticmethod
    def _tools():
        target = WebTarget("https://127.0.0.1:8443/", "https", "127.0.0.1", 8443, "/")
        return WebsiteTools(target, {"127.0.0.1"}, AgentBudget(max_duration_seconds=20),
                            allow_private_lab=True)

    def test_caller_mutation_after_record_cannot_change_recorded_bytes(self):
        tools = self._tools()
        data = {"status": 200, "nested": {"value": 1}}
        item = tools._record("http_request", "https://127.0.0.1:8443/", data)
        data["nested"]["value"] = 99
        data["added_later"] = "must not appear in evidence"
        self.assertEqual(item["data"]["nested"]["value"], 1)
        self.assertNotIn("added_later", item["data"])
        self.assertEqual(verify_observation_hashes(tools.observations), [])

    def test_analyze_security_config_hashes_analysis_id_before_recording(self):
        tools = self._tools()
        http = tools._record("http_request", "https://127.0.0.1:8443/",
                             {"status": 200, "headers": [["X-Frame-Options", "DENY"]],
                              "cookies": []})
        result = tools.analyze_security_config(http["id"])
        analysis = next(x for x in tools.observations if x["tool"] == "analyze_security_config")
        self.assertEqual(analysis["data"]["evidence_id_analysis"], analysis["id"])
        self.assertEqual(result["evidence_id_analysis"], analysis["id"])
        self.assertEqual(verify_observation_hashes(tools.observations), [])

    def test_potential_finding_hash_survives_report_provenance_backfill(self):
        tools = self._tools()
        http = tools._record("http_request", "https://127.0.0.1:8443/", {"status": 200})
        tools.record_potential_finding(
            "Demo interpretation", "Low", "low", [http["id"]], "Because of observed headers",
            remediation="Apply hardening", skill_id="website-recon", impact="Limited impact.")
        # Mirror _report(): backfill provenance on a copy of the findings.
        findings = copy.deepcopy(tools.all_findings())
        for finding in findings:
            finding["skill_activated"] = True
        for finding in findings:
            self.assertNotIn("skill_activated", next(
                x for x in tools.observations if x["tool"] == "record_potential_finding")["data"])
        self.assertEqual(verify_observation_hashes(tools.observations), [])


class StoredEvidenceIntegrityTests(unittest.TestCase):
    def test_stored_evidence_hashes_match_individually_and_report_agrees(self):
        script = [
            tc("c1", "activate_skill", {"skill_id": "website-recon", "reason": "recon"}),
            lambda m: tc("c2", "http_request", {"url": target_url(m), "reason": "fetch homepage"}),
            tc("c3", "activate_skill", {"skill_id": "http-security-analysis", "reason": "headers"}),
            lambda m: tc("c4", "analyze_security_config",
                         {"evidence_id": homepage_evidence_id(m), "reason": "deterministic checks"}),
            tc("c5", "activate_skill", {"skill_id": "website-recon", "reason": "finding skill"}),
            lambda m: tc("c6", "record_potential_finding", {
                "title": "Demo potential interpretation", "severity": "Low", "confidence": "low",
                "evidence_ids": [homepage_evidence_id(m)], "skill_id": "website-recon",
                "impact": "Limited impact.", "explanation": "Interpretation of recorded headers.",
                "remediation": "Harden the response.", "reason": "record potential finding"}),
            complete(),
        ]
        with tempfile.TemporaryDirectory() as tmp, LabServer() as site:
            _agent, _provider, report = run_agent(script, site.url, tmp, mode="quick")
            base = Path(report["report_paths"]["json"]).parent
            stored = json.loads((base / "evidence.json").read_text())

        self.assertEqual(verify_observation_hashes(stored), [],
                         "every stored observation must verify from its own bytes")
        tools_seen = {item["tool"] for item in stored}
        self.assertIn("record_potential_finding", tools_seen)
        self.assertIn("analyze_security_config", tools_seen)
        self.assertEqual(len(stored), len(report["evidence"]))
        self.assertEqual([x["evidence_id"] for x in report["evidence"]],
                         [x["id"] for x in stored])
        for entry in report["evidence"]:
            stored_item = next(x for x in stored if x["id"] == entry["evidence_id"])
            self.assertEqual(entry["sha256"], stored_item["sha256"])


if __name__ == "__main__":
    unittest.main()
