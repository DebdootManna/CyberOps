"""Typed errors. Nothing in CyberOps fails silently into a finding."""


class CyberOpsError(Exception):
    """Base class for expected, user-visible failures."""


class ValidationError(CyberOpsError):
    """Target/argument failed strict validation (before any network contact)."""


class AuthorisationError(CyberOpsError):
    """Missing/mismatched attestation or tier not permitted. No contact made."""


class ToolError(CyberOpsError):
    """A tool ran but failed/timed out; recorded as evidence, not a finding."""


class SkillError(CyberOpsError):
    """Skill discovery/validation problem."""


class ProviderError(CyberOpsError):
    """LLM provider unavailable/misconfigured; deterministic path still applies.

    ``transient`` marks clearly retryable timeout/connectivity failures
    (the agent loop retries those exactly once); ``status`` carries the
    HTTP status when the provider returned one. Permanent failures
    (401/402/403/404/429, invalid requests) are never transient.
    """

    def __init__(self, message: str = "", *, transient: bool = False,
                 status: int | None = None):
        super().__init__(message)
        self.transient = transient
        self.status = status


class ConfigError(CyberOpsError):
    """Configuration problem."""
