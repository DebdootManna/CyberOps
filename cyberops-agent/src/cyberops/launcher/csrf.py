"""Small same-origin check shared by the API and launcher control plane."""

from __future__ import annotations

import secrets
from urllib.parse import urlsplit


def browser_mutation_allowed(origin: str, host: str, scheme: str,
                             supplied_token: str, expected_token: str) -> bool:
    """Allow non-browser API clients, but require a same-origin token for browsers."""
    if not origin and not supplied_token:
        return True
    parsed = urlsplit(origin) if origin else None
    same_origin = bool(parsed and parsed.netloc.lower() == host.lower()
                       and parsed.scheme == scheme)
    return same_origin and bool(supplied_token) and secrets.compare_digest(supplied_token, expected_token)
