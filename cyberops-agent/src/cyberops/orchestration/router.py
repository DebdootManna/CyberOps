"""Natural-language command -> execution plan (deterministic, no contact).

Safety-critical classification is rule-based and testable. An LLM provider
may suggest capabilities (see providers/), but `Orchestrator` re-validates
every suggestion against the registry and this plan's target/tier ceiling.
Active-scan intents are refused here: Tier 3 does not exist in phase 1.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..skills.registry import SkillRegistry
from ..validation.target import ValidationError, parse_target

CANONICAL_ORDER = [
    "passive-recon", "http-security-analysis", "tls-security-analysis",
    "security-reporting", "cvss-scoring-advisory",
]

_ACTIVE_PATTERNS = [
    r"port\s*scan", r"brute[\s-]?force", r"\bfuzz", r"\bexploit\b", r"\bnmap\b",
    r"nuclei", r"\bzap\b", r"wordlist", r"directory\s+(bust|brute|enum)",
    r"gobuster", r"hydra", r"allow-active", r"active\s+scan", r"vulnerabilit\w*\s+scan",
    r"penetration\s+test", r"pentest", r"crawl",
]

_DEFAULT_TRIGGERS = {
    "passive-recon": ["passive", "recon", "reconnaissance", "domain", "dns", "registration", "whois", "subdomain", "certificate transparency", "footprint", "profile"],
    "http-security-analysis": ["http", "header", "cookie", "hsts", "csp"],
    "tls-security-analysis": ["tls", "ssl", "certificate", "cert ", "handshake"],
    "security-reporting": ["report", "summar", "write up", "write-up"],
}
_GENERIC_ASSESS = ["assess", "assessment", "evaluate", "weakness", "check", "audit", "inspect", "analyse", "analyze", "security"]

_HOST_RE = re.compile(
    r"(?:https?://)?(?:[a-zA-Z0-9-]+\.)+(?:[a-zA-Z]{2,}|xn--[a-zA-Z0-9-]+)"
    r"(?:\.[a-zA-Z]{2,})*(?::\d+)?(?:/[^\s\"'<>\]]*)?"
    r"|(?:https?://)?(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/[^\s\"'<>\]]*)?"
    r"|localhost(?::\d+)?(?:/[^\s\"'<>\]]*)?"
)
_TRAILING = ".,;:!?)\"'"


@dataclass
class Plan:
    command: str
    target_as_supplied: str = ""
    hostname: str = ""
    capabilities: list[str] = field(default_factory=list)
    requires_attestation: bool = True
    refusal: str = ""
    clarification: str = ""
    assumptions: list[str] = field(default_factory=list)
    provider_note: str = ""

    @property
    def actionable(self) -> bool:
        return bool(self.capabilities and self.target_as_supplied and not self.refusal)


class Router:
    def __init__(self, registry: SkillRegistry | None = None):
        self.registry = registry
        if registry is not None:
            self._triggers = {
                s.manifest.capability or s.id: [t.lower() for t in s.manifest.triggers]
                for s in registry._skills.values() if (s.manifest.capability or s.id) != "cvss-scoring-advisory"
            }
            # Fall back to defaults for any capability lacking trigger words.
            for cap, words in _DEFAULT_TRIGGERS.items():
                self._triggers.setdefault(cap, words)
                if not self._triggers.get(cap):
                    self._triggers[cap] = words
        else:
            self._triggers = dict(_DEFAULT_TRIGGERS)

    # -- target extraction ---------------------------------------------------
    def extract_targets(self, command: str) -> list[str]:
        found: list[str] = []
        for match in _HOST_RE.finditer(command):
            token = match.group(0).rstrip(_TRAILING)
            # Skip bare words that happen to end like a TLD-less fragment.
            try:
                parsed = parse_target(token, allow_path=True)
            except ValidationError:
                continue
            if parsed.hostname not in [parse_target(f, allow_path=True).hostname for f in found]:
                found.append(token)
        return found

    # -- planning -------------------------------------------------------------
    def plan(self, command: str, explicit_target: str | None = None) -> Plan:
        text = (command or "").strip()
        low = text.lower()
        plan = Plan(command=text)

        for pat in _ACTIVE_PATTERNS:
            if re.search(pat, low):
                plan.refusal = (
                    "This request describes active testing (Tier 3), which CyberOps "
                    "phase 1 does not implement. Phase 1 offers passive-recon "
                    "(Tier 0-1), http-security-analysis and tls-security-analysis "
                    "(Tier 2, single authorised host). Rephrase within those "
                    "boundaries or open a separate Tier-3 design."
                )
                return plan

        # Target: explicit argument wins; otherwise exactly one from the text.
        targets = self.extract_targets(text)
        if explicit_target:
            plan.target_as_supplied = explicit_target
            hosts = {self._host_of(explicit_target)}
            if len(hosts) > 1 or None in hosts:
                plan.clarification = "Explicit target is invalid; supply exactly one host."
                return plan
        elif len(targets) == 1:
            plan.target_as_supplied = targets[0]
        elif len(targets) > 1:
            plan.clarification = (
                f"Multiple targets found ({', '.join(targets)}). Phase 1 assesses "
                "exactly one host per run — name the single in-scope host."
            )
            return plan
        else:
            plan.clarification = "No target found. Name exactly one domain/host (e.g. example.com)."
            return plan
        try:
            plan.hostname = parse_target(plan.target_as_supplied, allow_path=True).hostname
        except ValidationError as exc:
            plan.clarification = f"Target invalid: {exc}"
            return plan

        hits: list[str] = []
        for cap in CANONICAL_ORDER:
            words = self._triggers.get(cap, [])
            if any(w in low for w in words):
                hits.append(cap)
        # "certificate" alone is ambiguous (CT vs TLS): passive-recon's trigger
        # list contains the phrase "certificate transparency"; bare
        # certificate/TLS wording routes to TLS (documented in assumptions).
        if "certificate transparency" in low and "tls-security-analysis" in hits \
                and not any(w in low for w in ("tls", "ssl", "handshake")):
            hits.remove("tls-security-analysis")
            plan.assumptions.append("Bare 'certificate' with CT wording routed to passive-recon, not TLS.")

        if not hits:
            if any(w in low for w in _GENERIC_ASSESS):
                if "full" in low or "complete" in low or "all" in low:
                    hits = ["passive-recon", "http-security-analysis", "tls-security-analysis"]
                    plan.assumptions.append("Generic full-assessment wording mapped to passive-recon + http + tls.")
                else:
                    hits = ["http-security-analysis", "tls-security-analysis"]
                    plan.assumptions.append(
                        "Generic assessment wording (no specific check named) mapped to "
                        "http-security-analysis + tls-analysis [ASSUMED]; passive-recon "
                        "not run — say 'passive recon' to include it.")
            else:
                plan.clarification = (
                    "I could not map this command to a phase-1 capability. Try e.g. "
                    "'passive reconnaissance on <domain>', 'inspect the HTTP security "
                    "headers of <host>', 'analyse the TLS configuration of <host>', "
                    "or 'generate a security assessment report'."
                )
                return plan

        if hits == ["security-reporting"]:
            plan.capabilities = hits
            return plan
        # Reporting is always appended by the engine; keep the plan honest:
        if "security-reporting" in hits:
            hits.remove("security-reporting")
            plan.assumptions.append("Reporting will be generated automatically from evidence.")
        plan.capabilities = [c for c in CANONICAL_ORDER if c in hits] or hits
        return plan

    @staticmethod
    def _host_of(token: str) -> str | None:
        try:
            return parse_target(token, allow_path=True).hostname
        except ValidationError:
            return None
