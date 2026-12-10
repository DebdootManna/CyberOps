"""Append-only JSONL audit log (schema v1). Refusals are logged too (§1.1).

v0.2: entries carry ``schema: 1``; configured redaction terms are applied;
``record()`` returns success instead of silently swallowing failures — the
orchestrator collects failures into ``RunOutcome.audit_errors`` and the CLI
surfaces them, so an unwritable audit log is visible, never silent.
"""

from __future__ import annotations

import json
from pathlib import Path

from .models import utcnow_iso
from .sanitize import redact_obj, sanitize_text

AUDIT_SCHEMA = 1


class AuditLog:
    def __init__(self, path: Path, redaction_terms: list[str] | tuple[str, ...] = ()):
        self.path = Path(path)
        self.redaction_terms = list(redaction_terms or [])

    def record(self, event: str, **fields) -> bool:
        entry: dict = {"schema": AUDIT_SCHEMA, "ts": utcnow_iso(),
                       "event": sanitize_text(event, 64)}
        for key, value in fields.items():
            if isinstance(value, str):
                entry[key] = sanitize_text(value, 512)
            elif isinstance(value, (int, float, bool, list, dict)) or value is None:
                entry[key] = value
            else:
                entry[key] = sanitize_text(value, 512)
        if self.redaction_terms:
            entry = redact_obj(entry, self.redaction_terms)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True, default=str) + "\n")
            return True
        except OSError:
            return False
