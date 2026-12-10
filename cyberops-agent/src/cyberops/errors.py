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
    """LLM provider unavailable/misconfigured; deterministic path still applies."""


class ConfigError(CyberOpsError):
    """Configuration problem."""
