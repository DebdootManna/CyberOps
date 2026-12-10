"""Evidence store: one JSON file per run under the configured data dir.

Evidence is never committed (data/ is git-ignored). Each record carries its
own raw_output_sha256; reports cite run_id + that hash.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..errors import ValidationError
from ..models import EvidenceRecord
from ..sanitize import sanitize_text

# Generated run ids only (models.new_run_id): run-YYYYMMDDTHHMMSSZ-<8 hex>.
# V-08: anything else (../secret, absolute paths, dots) is rejected before
# any path is constructed — defence in depth on top of containment below.
_RUN_ID_RE = re.compile(r"^run-\d{8}T\d{6}Z-[0-9a-f]{8}$")


class EvidenceStore:
    def __init__(self, directory: Path):
        self.directory = Path(directory)

    def _path_for(self, run_id: str) -> Path:
        if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
            raise ValidationError(f"invalid run_id rejected: {sanitize_text(run_id, 80)!r}")
        candidate = self.directory / f"{run_id}.json"
        if candidate.resolve().parent != self.directory.resolve():
            raise ValidationError("run_id resolves outside the evidence directory")
        return candidate

    def save(self, record: EvidenceRecord) -> Path:
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self._path_for(record.run_id)
        path.write_text(json.dumps(record.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
        return path

    def load(self, run_id: str) -> dict:
        return json.loads(self._path_for(run_id).read_text(encoding="utf-8"))

    def verify_run(self, run_id: str) -> bool:
        """True iff the stored record's hash matches its full contents (V-07)."""
        from ..models import verify_evidence_dict
        return verify_evidence_dict(self.load(run_id))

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
