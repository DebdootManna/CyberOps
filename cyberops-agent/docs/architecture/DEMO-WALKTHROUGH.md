# Demo Walkthrough — Loopback Lab Validation (2026-12-10)

Target: **loopback lab only** (`127.0.0.1`, harness on port 8443 — macOS
denies unprivileged binds on 443; the shipped CLI enforces port 443 and
works unchanged where a privileged bind is available, e.g. `sudo`).
No external host was contacted by the HTTP/TLS checks; passive recon used
the system resolver/`dig` for `localhost` plus RDAP/CT endpoints, which
degraded honestly (CT 502 → "not checked").

## Run it

```bash
PYTHONPATH=src python3 scripts/lab_demo.py      # weak lab site + HTTP/TLS checks
cyberops --allow-private-lab run --capability passive-recon --target localhost \
    --attest --attester "Demo Owner"            # real CLI passive path
cyberops verify <run_id>                        # integrity check (from demo output)
```

Artifacts: `data/evidence/<run_id>.json` (git-ignored), `data/demo/report.{json,md,html}`,
`data/demo/passive-report.md`, audit trail in `data/audit.jsonl`.

## What the lab plants vs. what was detected

Plant: no HSTS/CSP/XFO/XCTO/Referrer/Permissions headers; `sessionid` cookie
without Secure/HttpOnly/SameSite; `Server` + `X-Powered-By` banners;
`Access-Control-Allow-Origin: *` **with** credentials; self-signed 30-day
RSA-2048 cert (SAN localhost), server minimum TLS 1.2.

Detected (12 HTTP + 1 TLS findings, all evidence-cited):

- Medium: missing HSTS, missing CSP, session cookie lacks Secure, lacks
  HttpOnly, **wildcard CORS with credentials** (new catalogue check).
- Low: no clickjacking header, XCTO missing/incorrect, cookie lacks SameSite,
  wildcard CORS, **certificate expires within 90 days** (the 30-day lab cert).
- Informational: Referrer-Policy, Permissions-Policy, `Server`, `X-Powered-By`.
- TLS floor: TLS 1.0/1.1 correctly reported as refused by the server.

## False positives / negatives / unsupported

- **False positive (expected lab artifact):** cert-expiry Low is true of the
  30-day lab cert; TLS validation itself was `not-checked (lab)` by design.
- **No false negatives among planted issues.**
- **Unsupported (documented `not_checked`, by design):** CORS origin
  *reflection* (no Origin header is sent); dangerous HTTP methods (would
  need an OPTIONS request beyond the one-request budget); HTTP→HTTPS
  redirect over plain HTTP (port 80 contact is out of phase-1 scope);
  body vulnerabilities (body discarded beyond a byte count); DKIM (no
  evidenced selector); CT completeness (CT is not an inventory).
- **Confidence:** header/cookie/CORS observations are confirmed-from-evidence;
  severity is catalogue-assigned (owner sign-off pending). No CVSS numbers
  are emitted for these hardening findings (see `cyberops cvss`).

## Scope verification

HTTP/TLS tools connected only to the pinned `127.0.0.1` (8443 harness port). Audit shows `capability_run` entries for the two lab capabilities
plus the CLI passive run. No redirects were followed (none issued), no
out-of-scope host was resolved or contacted by Tier-2 tools.
