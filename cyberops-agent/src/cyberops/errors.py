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
    HTTP status when the provider returned one. HTTP 429 rate limiting is
    also transient (exactly one retry after the provider's window, via
    ``retry_after_seconds`` when supplied). Other permanent failures
    (401/402/403/404, invalid requests) are never transient.

    ``category`` is a stable machine-readable failure class for diagnostics
    (for example ``client_timeout``, ``connection_refused``, ``dns_failure``,
    ``authentication_failed``, ``billing_exhausted``, ``permission_restricted``,
    ``rate_limited``, ``upstream_server_error``, ``invalid_response``), and
    ``detail`` is a short, sanitized upstream message. Neither ever contains
    request headers, credentials, or request contents.
    """

    def __init__(self, message: str = "", *, transient: bool = False,
                 status: int | None = None, category: str = "",
                 detail: str = "", retry_after_seconds: float | None = None):
        super().__init__(message)
        self.transient = transient
        self.status = status
        self.category = category
        self.detail = detail
        self.retry_after_seconds = retry_after_seconds


class ConfigError(CyberOpsError):
    """Configuration problem."""
