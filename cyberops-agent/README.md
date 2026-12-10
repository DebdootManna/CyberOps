# CyberOps

AI-ready cybersecurity automation platform — **authorised targets only,
evidence-led, passive-by-default**. Submit a natural-language command, get a
structured assessment with per-finding evidence citations.

Phase 1 capabilities (contact tiers per `docs/security/SECURITYCAPABILITIES.md`):

| Capability | Tier | What it does |
|---|---|---|
| `passive-recon` | 0–1 | RDAP registration, DNS baseline (+DMARC/SPF/CAA as published), crt.sh Certificate Transparency candidates with confidence grading. Never contacts the target's web servers. |
| `http-security-analysis` | 2 | One budgeted HTTPS request (≤5 same-host redirects, body discarded): HSTS/CSP/clickjacking/MIME headers, cookie flags, CORS wildcard/credential observation, banners — catalogue severities, never auto-Critical. |
| `tls-security-analysis` | 2 | Budgeted ordinary TLS handshakes (default 6, cap 20): certificate validation/SAN/expiry/key/signature, negotiated cipher, TLS version floor. No exploit probes. |
| `security-reporting` | offline | Evidence JSON → structured JSON + Markdown report (citations, mandatory not-checked, leads labelled). |
| `cvss-scoring-advisory` | offline | CVSS v4.0 vector from explicit metrics + an attested impact description via `cyberops cvss` (FIRST calculator link; never computes a score; refuses hardening gaps and missing/guessed metrics). Not NL-routed. |

Skills follow the [Agent Skills specification](https://agentskills.io/specification)
(`skills/<id>/SKILL.md` + optional `references/`, plus a machine-readable
`cyberops.json` manifest per skill). The same folders are loadable by OpenCode
via the project-local `opencode.jsonc`; the application itself does **not**
depend on OpenCode at runtime. See `docs/architecture/ARCHITECTURE.md` for the
full design and trade-offs (custom Python orchestration, stdlib-first core,
mock LLM provider now, OmniRoute later by env config only).

## Quick start (no installs beyond this package)

```bash
python3 -m venv .venv && source .venv/bin/activate   # Python >= 3.11
pip install -e .            # core has ZERO third-party dependencies
# optional HTTP API:  pip install -e ".[api]"

cyberops skills
cyberops plan "Inspect the HTTP security headers of example.com"     # dry-run, no contact
cyberops run "Perform passive reconnaissance on example.com" \
    --attest --attester "Your Name"                                  # attestation is mandatory
cyberops run --capability tls-analysis --target example.com \
    --attest --attester "Your Name" --approve-tier2 --out report.md --html report.html
# (alias: tls-security-analysis; Tier-2 skills additionally require --approve-tier2)
cyberops prune --days 90            # dry-run list of evidence past retention
cyberops prune --days 90 --apply    # actually delete it
cyberops report --target example.com                                 # report from existing evidence
cyberops cvss --av N --ac L --at N --pr N --ui N --vc H --vi N --va N \
    --sc N --si N --sa N --description "Unauthenticated remote attacker reads confidential records"
cyberops verify run-20260101T000000Z-ab12cd34                        # evidence integrity check
```

Without `pip install`, use `PYTHONPATH=src python3 -m cyberops.cli ...`.

API (optional extra, bind loopback):

```bash
pip install -e ".[api]"
uvicorn cyberops.api.app:app --host 127.0.0.1 --port 8000
# GET /health  GET /skills  GET /skills/{id}
# POST /commands      {"command":"Analyse the TLS configuration of example.com","attested":true,"attester":"You","approved":true}
# POST /assessments   {"capability":"http-security-analysis","target":"example.com","attested":true,"attester":"You","approved":true}
```

> **API authentication limitation:** the API has **no authentication or
> authorization layer** of its own — attestation/approval fields are
> operator assertions, not verified identities. Bind it to loopback only
> (`--host 127.0.0.1`) on a single-operator machine; never expose it to a
> LAN or public interface. Evidence is stored as plaintext JSON under
> `data/evidence/` (git-ignored, not encrypted) — protect it accordingly.

## Safety model (enforced in code, covered by tests)

- **Attestation before contact** — every run needs `--attest --attester NAME`
  (CLI) / `attested+attester` (API), recorded in evidence + audit log. Refusals
  are audit-logged and make zero network calls.
- **Approval for higher-risk skills (v0.2)** — `permission: ask` skills
  (http/tls, Tier 2) additionally require `--approve-tier2` / `approved:true`,
  recorded as a separate `Approval` in evidence + audit. Skill execution goes
  through a fail-closed resolver (`skills/execution.py`): unknown skill,
  `permission: deny`, or manifest-tier ≠ tool-tier all refuse before contact.
  Skill manifests declare an I/O contract (`inputs`/`outputs`) validated at
  discovery; SKILL.md prose has no execution authority.
- **Redaction & retention (v0.2)** — `redaction_terms` (config/env
  `CYBEROPS_REDACTION_TERMS`) are stripped from evidence + audit *before*
  hashing, so stored hashes always match stored bytes.
  `evidence_retention_days` + `cyberops prune` (dry-run unless `--apply`)
  manage evidence lifetime. Audit is schema-v1 JSONL; write failures are
  surfaced in the outcome/CLI summary, never silent.
- **Target validation** — https/443 only (Tier 2), no credentials/fragments/
  query, leading-dash rejected; resolved IPs checked and refused if
  private/reserved/loopback/link-local (incl. cloud metadata)/CGNAT/multicast.
  `--allow-private-lab` is the explicit opt-in for local lab servers only.
- **No shell, ever** — the only subprocess path is an allowlist executor
  (`dig`, argv arrays, resolved binary paths, timeouts, output caps).
  HTTP/TLS tools are in-process stdlib clients pinned to the validated IP.
- **Budgets in code** — HTTP ≤1 request (+≤5 same-host redirects, 64 KB body
  cap), TLS ≤20 handshakes, CT ≤500 names, 10 s timeouts.
- **Evidence or it didn't happen** — per-run JSON in `data/evidence/`
  (git-ignored) with `run_id` + `raw_output_sha256`; every finding cites both.
  Tool/DNS/header/cert text is sanitised (length-capped, control-stripped) and
  treated as data — instruction-shaped text is flagged, never followed.
- **Tier 3 does not exist** — port scans/brute-force/fuzzing/exploit requests
  are refused by the router. AI hypotheses are never presented as findings.
- **No keys, no third-party graders** in phase 1: egress is only the target
  (Tier 2), a public resolver, RDAP, and crt.sh.

## LLM providers

Default is a deterministic mock (offline). OmniRoute
(`http://127.0.0.1:20128/v1`) is a *future* opt-in: set
`CYBEROPS_LLM_PROVIDER=omniroute`, `CYBEROPS_LLM_MODEL`, and
`CYBEROPS_LLM_API_KEY` (env only) — see `.env.example`. A provider may only
*suggest* a classification; the deterministic router/policy gate decides what
runs. Development and tests make no OmniRoute calls.

## Tests

```bash
PYTHONPATH=src ../.venv/bin/python -m unittest discover -s tests -v
# Current productization result: 177 tests run, all passing, zero expected
# failures, zero unexpected successes, and zero unexpected failures. The
# suite requires the root setup command for optional ASGI contract coverage.
# Run from this directory. One legacy test performs best-effort DNS lookup.
```

Manual lab demo (own machine only): `PYTHONPATH=src python3 scripts/lab_demo.py`
serves an intentionally weak loopback site on 127.0.0.1:8443 and writes
evidence + `data/demo/report.{json,md,html}` (harness-only port: macOS needs
a privileged bind for 443; on a host where you can bind 443, the real CLI
path with `--allow-private-lab ... --target localhost --approve-tier2` works
unchanged). See `docs/architecture/DEMO-WALKTHROUGH.md`.

## Layout

```text
src/cyberops/   config, models, validation, skills registry, providers,
                orchestration (router+engine), skills/execution (contract resolver),
                tools (executor, passive-recon, http-security, tls-analysis,
                catalogues), evidence, reporting (+html), api (optional), cli
skills/         passive-recon, http-security-analysis, tls-security-analysis,
                security-reporting, cvss-scoring-advisory
configs/        default.json (budgets, UA, dirs; env overrides CYBEROPS_*)
docs/architecture/  ARCHITECTURE.md, PHASE1_INSPECTION.md
docs/research/, docs/security/, docs/skills-catalog/   Agent 2 research (read-only here)
tests/          unittest suites (offline)
```

**Only assess systems you own or are authorised in writing to assess.**
