# HTTP Catalogue (severity defaults — implemented in tools/catalogues.py)

Basis: OWASP WSTG/ASVS-class guidance. v0.1 mapping proposed for owner sign-off.

| Check | Absent/weak → severity |
|---|---|
| Strict-Transport-Security | missing → Medium; max-age missing/short (<31536000) → Low; no includeSubDomains → Informational note. Preload absence is never a finding. |
| Content-Security-Policy | missing → Medium; present without frame-ancestors → Low |
| X-Frame-Options | absent AND no frame-ancestors → Low |
| X-Content-Type-Options | missing or ≠ nosniff → Low |
| Referrer-Policy / Permissions-Policy | missing → Informational |
| Cookie Secure | missing → Medium if session-like name, else Low |
| Cookie HttpOnly | missing on session-like cookie → Medium |
| Cookie SameSite | missing → Low (session-like) / Informational |
| `__Host-` prefix violations | Medium · `__Secure-` without Secure → Medium |
| Server / X-Powered-By banners | Informational (never a vulnerability) |

Session-like cookie name heuristic: contains sess/session/auth/token/jwt/sid/login.
Results are stated for the single URL checked — never generalised site-wide.
