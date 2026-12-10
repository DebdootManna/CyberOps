"""Provider protocol. A provider may SUGGEST; it may never execute.

The orchestrator validates any suggestion against the skill registry, the
deterministically extracted target, and tier ceilings before acting.
Providers receive only the user's command text (and, for summarise(), already
sanitised evidence) — never tool handles, never credentials.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


@dataclass
class ProviderSuggestion:
    capabilities: list[str] = field(default_factory=list)
    target: str = ""
    summary: str = ""
    raw_model_name: str = ""


@runtime_checkable
class LLMProvider(Protocol):
    name: str

    def suggest_plan(self, command: str) -> ProviderSuggestion | None:
        """Suggest capability ids for a natural-language command, or None."""
        ...

    def summarise(self, evidence_text: str) -> str | None:
        """Optional executive-summary prose over sanitised evidence, or None."""
        ...
