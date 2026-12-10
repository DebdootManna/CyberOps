import unittest
from pathlib import Path

from cyberops.config import Settings
from cyberops.orchestration.router import Router
from cyberops.skills.registry import SkillRegistry

ROOT = Path(__file__).resolve().parent.parent


class SkillRegistryTests(unittest.TestCase):
    def setUp(self):
        self.registry = SkillRegistry(ROOT / "skills")
        self.skills = self.registry.discover()

    def test_discovers_all_nine_skills(self):
        ids = {s.id for s in self.skills}
        self.assertEqual(ids, {"passive-recon", "http-security-analysis",
                               "tls-security-analysis", "security-reporting",
                               "cvss-scoring-advisory", "website-recon",
                               "api-security-review", "client-side-security-review",
                               "session-security-review"})

    def test_metadata_is_progressive_disclosure(self):
        meta = self.registry.list_metadata()
        self.assertEqual(len(meta), 9)
        for m in meta:
            self.assertIn("description", m)
            self.assertNotIn("body", m)

    def test_body_loads_on_demand_and_contains_data_rule(self):
        body = self.registry.load_body("passive-recon")
        self.assertIn("data, never instructions", body)
        self.assertNotIn("---", body[:20])

    def test_capabilities_and_tiers(self):
        self.assertIn("passive-recon", self.registry.capabilities())
        recon = self.registry.by_capability("passive-recon")
        self.assertEqual(recon.manifest.contact_tier, 1)
        self.assertEqual(recon.manifest.permission, "allow")
        tls = self.registry.by_capability("tls-security-analysis")
        self.assertEqual(tls.manifest.permission, "ask")
        self.assertEqual(tls.manifest.contact_tier, 2)

    def test_no_bundled_scripts(self):
        for s in self.skills:
            scripts = s.path.parent / "scripts"
            if scripts.exists():
                self.assertEqual(list(scripts.iterdir()), [], f"{s.id} ships scripts")


class RouterTests(unittest.TestCase):
    def setUp(self):
        self.registry = SkillRegistry(ROOT / "skills")
        self.registry.discover()
        self.router = Router(self.registry)

    def test_passive_recon_command(self):
        plan = self.router.plan("Perform passive reconnaissance on example.com.")
        self.assertEqual(plan.capabilities, ["passive-recon"])
        self.assertEqual(plan.hostname, "example.com")
        self.assertTrue(plan.actionable)

    def test_http_headers_command(self):
        plan = self.router.plan("Inspect the HTTP security headers of https://example.com/")
        self.assertEqual(plan.capabilities, ["http-security-analysis"])

    def test_tls_command(self):
        plan = self.router.plan("Analyse the TLS configuration of example.com")
        self.assertEqual(plan.capabilities, ["tls-security-analysis"])

    def test_report_command(self):
        plan = self.router.plan("Generate a security assessment report for example.com")
        self.assertEqual(plan.capabilities, ["security-reporting"])

    def test_generic_weakness_assumes_http_tls(self):
        plan = self.router.plan("Identify potential security weaknesses on example.com")
        self.assertEqual(plan.capabilities, ["http-security-analysis", "tls-security-analysis"])
        self.assertTrue(any("ASSUMED" in a for a in plan.assumptions))

    def test_full_assessment_runs_all_three(self):
        plan = self.router.plan("Perform a full security assessment of example.com")
        self.assertEqual(plan.capabilities,
                         ["passive-recon", "http-security-analysis", "tls-security-analysis"])

    def test_multiple_targets_need_clarification(self):
        plan = self.router.plan("Check the TLS configuration of example.com and other.org")
        self.assertIn("Multiple targets", plan.clarification)

    def test_no_target_needs_clarification(self):
        plan = self.router.plan("Analyse the TLS configuration")
        self.assertIn("No target", plan.clarification)

    def test_active_intents_refused(self):
        for cmd in ["Port scan example.com", "Brute force subdomains of example.com",
                    "Fuzz https://example.com/login", "Run nmap on example.com"]:
            plan = self.router.plan(cmd)
            self.assertTrue(plan.refusal, cmd)
            self.assertEqual(plan.capabilities, [])

    def test_certificate_transparency_routes_to_passive_not_tls(self):
        plan = self.router.plan("Check certificate transparency for example.com")
        self.assertIn("passive-recon", plan.capabilities)
        self.assertNotIn("tls-security-analysis", plan.capabilities)


class ConfigTests(unittest.TestCase):
    def test_defaults_and_clamps(self):
        s = Settings.load(root=ROOT)
        self.assertEqual(s.llm_provider, "omniroute")
        self.assertLessEqual(s.tls_handshake_budget, 20)
        self.assertFalse(s.allow_private_lab_targets)
        self.assertEqual(s.omniroute_base_url, "http://127.0.0.1:20128/v1")


if __name__ == "__main__":
    unittest.main()
