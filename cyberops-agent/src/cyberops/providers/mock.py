"""Mock provider: deterministic, offline, zero-dependency (development default).

Implements the same trigger logic the router uses as its deterministic base,
so `plan` and tests behave identically with no network and no model.
"""

from __future__ import annotations

from .base import ProviderSuggestion


class MockProvider:
    name = "mock"

    def __init__(self, capabilities: dict[str, list[str]] | None = None):
        # capability -> trigger substrings (lower-case)
        self.capabilities = capabilities or {
            "passive-recon": ["passive", "recon", "domain", "dns", "registration", "subdomain", "certificate transparency", "ct "],
            "http-security-analysis": ["http", "header", "cookie"],
            "tls-security-analysis": ["tls", "ssl", "certificate", "cert"],
            "security-reporting": ["report", "summar"],
        }

    def suggest_plan(self, command: str) -> ProviderSuggestion | None:
        text = command.lower()
        hits = [cap for cap, words in self.capabilities.items()
                if any(w in text for w in words)]
        return ProviderSuggestion(capabilities=hits, raw_model_name="mock-rules-v1")

    def summarise(self, evidence_text: str) -> str | None:
        return None  # deterministic reporting is authoritative in v0.1
