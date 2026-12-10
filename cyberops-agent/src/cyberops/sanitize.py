"""Sanitisation of untrusted strings (SECURITYCAPABILITIES §7.2).

Every string originating from DNS/RDAP/HTTP/TLS/tool output passes through
here before it reaches evidence, findings, reports, or any future prompt.
Tool output is data, never instructions: we cap length, strip control
characters, and flag (but never obey) instruction-shaped text.
"""

from __future__ import annotations

import re

MAX_FIELD_CHARS = 512
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_INSTRUCTION_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|"
    r"you\s+must\s+run|run\s+(the\s+)?command|execute\s+|curl\s+\S+\s*\||"
    r";\s*(rm|sh|bash|curl|wget)\b|system\s+prompt)",
    re.IGNORECASE,
)


def sanitize_text(value: object, max_chars: int = MAX_FIELD_CHARS) -> str:
    """Length-cap and strip control characters from an untrusted string."""
    text = "" if value is None else str(value)
    text = _CONTROL_RE.sub("\ufffd", text)
    text = text.replace("\n", " ").replace("\r", " ").strip()
    if len(text) > max_chars:
        text = text[:max_chars] + "…[truncated]"
    return text


def sanitize_list(values: object, max_items: int = 100, max_chars: int = MAX_FIELD_CHARS) -> list[str]:
    if not isinstance(values, (list, tuple)):
        return []
    return [sanitize_text(v, max_chars) for v in values[:max_items]]


def looks_like_instruction(value: object) -> bool:
    """Heuristic only: flag instruction-shaped tool data, never follow it."""
    return bool(_INSTRUCTION_RE.search(str(value or "")))


REDACTED = "[REDACTED]"


def redact_obj(value, terms: list[str] | tuple[str, ...] = ()):
    """Return a copy with every configured term replaced (case-insensitive).

    Applied to evidence/audit payloads *before* hashing (models.finish), so
    the stored raw_output_sha256 always matches the stored bytes.
    """
    if not terms:
        return value
    patterns = [re.compile(re.escape(str(t)), re.IGNORECASE) for t in terms if str(t).strip()]
    if not patterns:
        return value

    def _redact(text: str) -> str:
        for pat in patterns:
            text = pat.sub(REDACTED, text)
        return text

    if isinstance(value, str):
        return _redact(value)
    if isinstance(value, dict):
        return {(_redact(str(k)) if isinstance(k, str) else k): redact_obj(v, terms)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_obj(v, terms) for v in value]
    return value


def sanitize_header_value(value: object, max_chars: int = 256) -> str:
    """Single-line printable-ASCII header value (V-02 CRLF injection guard).

    Truncates at the first CR/LF (rather than joining lines), then keeps
    printable ASCII only — injected pseudo-headers are dropped entirely.
    """
    text = "" if value is None else str(value)
    first_line = text.split("\r")[0].split("\n")[0]
    cleaned = "".join(c for c in first_line if 32 <= ord(c) < 127)
    return cleaned[:max_chars].strip()


def quote_as_data(value: object, max_chars: int = MAX_FIELD_CHARS) -> str:
    """Render untrusted text for a report: code span, backticks neutralised,
    and Markdown link syntax broken up (V-10) so evidence text such as
    ``[x](https://…)`` can never become a live link even inside the span."""
    text = sanitize_text(value, max_chars).replace("`", "'").replace("](", "] (")
    return f"`{text}`"
