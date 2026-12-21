"""Configuration: JSON defaults + CYBEROPS_* env overrides. No secrets here."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .errors import ConfigError
from .sanitize import sanitize_header_value

_TRUE = {"1", "true", "yes", "on"}
# ``none`` is accepted as a compatibility synonym for disabling the hint; it
# normalises to the empty string so no ``reasoning_effort`` field is forwarded.
REASONING_EFFORT_VALUES = {"", "none", "minimal", "low", "medium", "high", "xhigh", "max"}
_REASONING_EFFORT_DISABLED = {"", "none"}


def normalize_reasoning_effort(value) -> str:
    """Validate and normalise the OpenAI-compatible reasoning hint.

    Non-string values are rejected (never silently treated as disabled),
    unsupported strings raise ConfigError, and ``none``/empty become ``""``
    so callers omit the field entirely.
    """
    if not isinstance(value, str):
        raise ConfigError(
            "llm_reasoning_effort must be a string, got " + type(value).__name__)
    effort = value.strip().lower()
    if effort not in REASONING_EFFORT_VALUES:
        raise ConfigError(
            "llm_reasoning_effort must be one of: " + ", ".join(sorted(REASONING_EFFORT_VALUES)))
    return "" if effort in _REASONING_EFFORT_DISABLED else effort


@dataclass
class Settings:
    http_timeout_seconds: float = 10.0
    dns_timeout_seconds: float = 5.0
    http_max_redirects: int = 5
    http_body_cap_bytes: int = 65536
    tls_handshake_budget: int = 20
    ct_max_names: int = 500
    user_agent: str = "CyberOps/0.2.1 (+local-assessment; authorised-targets-only)"
    evidence_dir: str = "data/evidence"
    audit_log: str = "data/audit.jsonl"
    llm_provider: str = "omniroute"  # mandatory for actual assessments; mocks are test-only
    omniroute_base_url: str = "http://127.0.0.1:20128/v1"
    llm_model: str = ""
    llm_api_key: str = ""  # env-only; never from config files
    # OpenAI-compatible reasoning hint forwarded to OmniRoute. Tool selection
    # with many schemas otherwise lets reasoning models spend unbounded hidden
    # reasoning before emitting a tool call (observed as a 90s client timeout).
    # "low" keeps hidden reasoning bounded; an empty string disables the hint.
    llm_reasoning_effort: str = "low"
    allow_private_lab_targets: bool = False
    skills_dir: str = "skills"
    # Evidence lifecycle (v0.2): 0 = retention disabled (keep indefinitely).
    evidence_retention_days: int = 0
    # Literal substrings redacted from evidence + audit before hashing (C).
    redaction_terms: list = field(default_factory=list)
    project_root: Path = Path(".")

    @classmethod
    def load(cls, root: Path | None = None, config_path: Path | None = None) -> "Settings":
        root = (root or Path.cwd()).resolve()
        s = cls(project_root=root)
        cfg_file = config_path or (root / "configs" / "default.json")
        if cfg_file.exists():
            try:
                data = json.loads(cfg_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ConfigError(f"cannot read config {cfg_file}: {exc}") from exc
            for key, value in data.items():
                # V-03: credentials are env-only by contract and must never
                # be loadable from a (potentially shared/committed) config
                # file. project_root is likewise set only from the root arg.
                if key in ("llm_api_key", "project_root"):
                    continue
                if hasattr(s, key):
                    setattr(s, key, value)
        # Env overrides (CYBEROPS_<UPPERCASED FIELD>).
        env_map = {
            "CYBEROPS_HTTP_TIMEOUT_SECONDS": ("http_timeout_seconds", float),
            "CYBEROPS_EVIDENCE_DIR": ("evidence_dir", str),
            "CYBEROPS_AUDIT_LOG": ("audit_log", str),
            "CYBEROPS_LLM_PROVIDER": ("llm_provider", str),
            "CYBEROPS_OMNIROUTE_BASE_URL": ("omniroute_base_url", str),
            "CYBEROPS_LLM_MODEL": ("llm_model", str),
            "CYBEROPS_LLM_API_KEY": ("llm_api_key", str),
            "CYBEROPS_SKILLS_DIR": ("skills_dir", str),
            "CYBEROPS_EVIDENCE_RETENTION_DAYS": ("evidence_retention_days", int),
            "OMNIROUTE_BASE_URL": ("omniroute_base_url", str),
            "OMNIROUTE_MODEL": ("llm_model", str),
            "OMNIROUTE_API_KEY": ("llm_api_key", str),
            "CYBEROPS_LLM_REASONING_EFFORT": ("llm_reasoning_effort", str),
            "OMNIROUTE_REASONING_EFFORT": ("llm_reasoning_effort", str),
        }
        if "CYBEROPS_REDACTION_TERMS" in os.environ:
            s.redaction_terms = [t.strip() for t in os.environ["CYBEROPS_REDACTION_TERMS"].split(",") if t.strip()]
        for env_key, (field_name, caster) in env_map.items():
            if env_key in os.environ:
                try:
                    setattr(s, field_name, caster(os.environ[env_key]))
                except ValueError as exc:
                    raise ConfigError(f"bad value for {env_key}: {exc}") from exc
        if os.environ.get("CYBEROPS_ALLOW_PRIVATE_LAB", "").strip().lower() in _TRUE:
            s.allow_private_lab_targets = True
        # Clamp budgets to safe ceilings regardless of config tampering.
        # V-04: malformed numerics raise ConfigError (not bare ValueError),
        # and dns_timeout_seconds gets the same 0-30s window as HTTP.
        try:
            s.http_max_redirects = max(0, min(int(s.http_max_redirects), 5))
            s.tls_handshake_budget = max(1, min(int(s.tls_handshake_budget), 20))
            s.ct_max_names = max(1, min(int(s.ct_max_names), 500))
            s.http_body_cap_bytes = max(0, min(int(s.http_body_cap_bytes), 65536))
            s.http_timeout_seconds = float(s.http_timeout_seconds)
            s.dns_timeout_seconds = float(s.dns_timeout_seconds)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"invalid numeric configuration value: {exc}") from exc
        if not (0 < s.http_timeout_seconds <= 30):
            s.http_timeout_seconds = 10.0
        if not (0 < s.dns_timeout_seconds <= 30):
            s.dns_timeout_seconds = 5.0
        # V-02: User-Agent is interpolated into HTTP requests — single-line it.
        s.user_agent = sanitize_header_value(s.user_agent) or \
            "CyberOps (+local-assessment; authorised-targets-only)"
        s.llm_reasoning_effort = normalize_reasoning_effort(s.llm_reasoning_effort)
        s.evidence_retention_days = max(0, int(s.evidence_retention_days))
        if not isinstance(s.redaction_terms, list):
            s.redaction_terms = []
        s.redaction_terms = [str(t) for t in s.redaction_terms if str(t).strip()]
        return s

    def evidence_path(self) -> Path:
        p = Path(self.evidence_dir)
        return p if p.is_absolute() else self.project_root / p

    def audit_path(self) -> Path:
        p = Path(self.audit_log)
        return p if p.is_absolute() else self.project_root / p

    def skills_path(self) -> Path:
        p = Path(self.skills_dir)
        return p if p.is_absolute() else self.project_root / p
