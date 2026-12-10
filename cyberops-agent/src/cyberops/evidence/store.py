"""Evidence store: one JSON file per run under the configured data dir.

Evidence is never committed (data/ is git-ignored). Each record carries its
own raw_output_sha256; reports cite run_id + that hash.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..models import EvidenceRecord
from ..sanitize import sanitize_text


class EvidenceStore:
    def __init__(self, directory: Path):
        self.directory = Path(directory)

    def save(self, record: EvidenceRecord) -> Path:
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / f"{sanitize_text(record.run_id, 64)}.json"
        path.write_text(json.dumps(record.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
        return path

    def load(self, run_id: str) -> dict:
        path = self.directory / f"{sanitize_text(run_id, 64)}.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def list_paths(self) -> list[Path]:
        if not self.directory.is_dir():
            return []
        return sorted(self.directory.glob("*.json"))

    def prune_older_than(self, days: int, now_ts: float | None = None,
                         apply: bool = True) -> list[Path]:
        """Retention (v0.2): return evidence files older than `days`.

        days<=0 disables retention. With apply=False this is a dry run
        (paths that *would* be removed); nothing is deleted implicitly.
        """
        if days <= 0:
            return []
        import time
        cutoff = (time.time() if now_ts is None else now_ts) - days * 86400
        doomed = [p for p in self.list_paths() if p.stat().st_mtime < cutoff]
        if apply:
            for path in doomed:
                path.unlink()
        return doomed
