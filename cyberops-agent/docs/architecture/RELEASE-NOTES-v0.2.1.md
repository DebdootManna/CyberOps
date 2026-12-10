# CyberOps v0.2.1 — Release Notes (2026-12-10)

Security-hardening patch release. **No new dependencies. No architecture change.**

## Fixed (all 18 audit findings V-01…V-18 now closed)

- OmniRoute URL parsing (exact-host loopback, no userinfo) — V-01
- User-Agent CRLF/header-injection guard — V-02
- API key env-only (config file can no longer set it or `project_root`) — V-03
- Config validation: DNS timeout clamped, malformed numerics → `ConfigError` — V-04
- CT shared-certificate registrable-domain computation — V-05
- DNS argv injection via CT/CNAME names (strict validation + dig-layer guard) — V-06
- Evidence hash covers the full record — V-07
- EvidenceStore run-id path-traversal guard — V-08
- Report-only exact-host matching — V-09
- Markdown injection neutralisation — V-10
- TLS budget exhaustion ≠ validation failure — V-11
- Lab verification bypass scoped per pinned IP (HTTP + TLS) — V-12
- Shared injection heuristic in HTTP tool — V-13
- Bounded (2 MB) RDAP/CT/OmniRoute response reads — V-14
- Redaction values-only for Findings — V-15
- Report citations always recomputed — V-16
- Non-canonical numeric IP rejection — V-17
- Embedded-IPv4 metadata blocking incl. local-use NAT64 — V-18 (+residual)

## Added / completed

- `cyberops cvss` — offline CVSS v4.0 vector advisory (evidence+audit;
  never computes a numeric score; previously documented limitation resolved).
- `cyberops verify <run_id>` — evidence integrity verification.
- HTTP catalogue: CORS wildcard/credentials observation.
- Loopback lab demo harness (`scripts/lab_demo.py`) + walkthrough doc.
- Version unified to 0.2.1; app-level `.gitignore` for packaging artifacts.

## Breaking changes

- Evidence hash scheme changed (V-07): pre-v0.2 evidence files do not
  verify under the new scheme; regenerate if verification matters.
- Tier-2 assessment now requires explicit approval (`--approve-tier2` /
  API `approved:true`) in addition to attestation (v0.2.0 behaviour, retained).

## Tests

155 passing, zero expected failures (baseline 145 with 11 expected failures).
