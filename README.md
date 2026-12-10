# CyberOps

CyberOps is a local, evidence-led security assessment platform for operators
who need bounded, repeatable checks against systems they own or are authorized
to assess. It combines passive reconnaissance, limited HTTP/TLS analysis,
tamper-evident evidence, audit records, and JSON, Markdown, and HTML reports.

CyberOps is security-first: deterministic policy gates decide what can run;
LLMs can only suggest. Every assessment requires an explicit authorization
attestation. HTTP and TLS checks also require separate Tier 2 approval.
Active scanning, brute force, fuzzing, and exploitation are out of scope.

This checkout contains a v0.3.0 productization preview. Package metadata is
still `0.2.1`; before publishing v0.3.0, synchronize the package version,
runtime version, HTTP User-Agent, and passive-recon tool metadata as one
release change. The setup and controlled local runtime workflow are verified;
the version metadata is intentionally unchanged in this preview.

## Features

- Local dashboard and Python CLI backed by the same orchestration and policy
  engine.
- Passive RDAP, DNS, and Certificate Transparency reconnaissance.
- Budgeted HTTPS header and TLS configuration checks.
- Evidence integrity verification, JSONL audit logging, and configurable
  retention/redaction.
- JSON, Markdown, and self-contained HTML reports.
- Offline CVSS v4 advisory (builds a vector; does not calculate a score).
- Mock provider by default; optional OmniRoute provider through an existing
  local OmniRoute deployment.
- Launcher status, prerequisite checks, owned-service lifecycle controls, and
  timestamped local logs.

## Architecture

```mermaid
flowchart TD
  U[Operator] --> D[Local browser dashboard]
  U --> C[Python CLI]
  D --> LM[Loopback launcher manager]
  LM --> A[Supervised FastAPI API]
  C --> O[Orchestrator]
  A --> O
  O --> P[Policy gates: attestation, approval, scope]
  P --> R[Skill registry and execution contracts]
  R --> T[Passive recon, HTTP, TLS tools]
  T --> E[Evidence store and integrity hashes]
  T --> L[Append-only audit log]
  E --> G[JSON / Markdown / HTML reports]
  O -. optional suggestions .-> M[Mock provider]
  O -. optional suggestions .-> OR[OmniRoute on loopback]
  OR --> X[External LLM provider]
  LM -. starts/stops only its own Compose project .-> OR
```

The dashboard does not have a separate assessment engine. The loopback
manager serves the dashboard and supervises the existing API as a separate
process; dashboard assessment requests pass through to the existing
orchestrator. The launcher and CyberOps core do not require Docker; OmniRoute
is optional and remains independently operable.

## Requirements

- macOS is the primary documented target; Python 3.11 or newer is required.
- Docker Desktop is optional and only needed if you want the bundled OmniRoute
  Compose deployment. The launcher does not install Docker or start Docker
  Desktop unless `auto_start_docker` is explicitly enabled.
- The core CLI has no third-party runtime dependencies. The dashboard uses the
  existing optional FastAPI/Uvicorn extra.

## Install and start

From a fresh checkout, create a repository-local virtual environment and
install the app plus dashboard dependencies. The setup command asks before
creating the environment or installing packages:

```bash
python3 run.py setup
```

Then start CyberOps:

```bash
python3 run.py
```

The manager and dashboard bind to `http://127.0.0.1:8765` by default. The
assessment API uses a second loopback-only port (`8766`) behind the manager.
For a minimal
noninteractive install, explicitly confirm setup with
`python3 run.py setup --yes`. This installs only from the checked-out
`cyberops-agent` package and does not install globally.

## Launcher commands

```text
python3 run.py                 Start, open, and monitor (Ctrl+C shuts it all down)
python3 run.py start           Start CyberOps in the background
python3 run.py stop            Gracefully stop launcher-owned services
python3 run.py restart         Restart CyberOps
python3 run.py status          Show local status
python3 run.py doctor          Check Python, Docker, config, and API dependencies
python3 run.py logs            Show recent launcher/server logs
python3 run.py logs --follow   Follow launcher/server logs
python3 run.py --help          Show all commands
```

The local manager remains available while the assessment API is stopped, so
you can start or restart CyberOps from the dashboard. `start` returns after
readiness and leaves the managed manager and API running. The launcher tracks
the manager, API child, and service ownership in a private runtime state file
under `cyberops-agent/data/launcher/`. `stop` shuts down the manager and API,
then stops only the OmniRoute Compose project it started. An already-running
OmniRoute instance is left running. Evidence and configuration data are
preserved during shutdown.

## OmniRoute (optional)

OmniRoute remains a separately managed Docker Compose service under
[`omniroute/`](omniroute/README.md). It is not required for CyberOps. Defaults
keep the service on loopback and leave automatic startup disabled. To opt in,
edit `cyberops.json` and set `auto_start_omniroute` to `true`, or start it from
the dashboard Services page. Docker Engine readiness, OmniRoute's health
endpoint, and actual model inference are shown separately.
The checked [`OmniRoute environment example`](omniroute/.env.selfhost.example)
contains bind/port settings and no credential values.

Provider selection is explicit in `cyberops.json` (`mock` by default,
`omniroute` to opt in). Set `CYBEROPS_LLM_MODEL` and, if required,
`CYBEROPS_LLM_API_KEY` in the environment. Secret values are not stored in
committed configuration or returned to the dashboard. No silent provider
switch occurs: if OmniRoute cannot be constructed, the API reports its active
provider and emits a warning in launcher logs.

## Configuration

`cyberops.json` contains non-secret launcher preferences: loopback bind and
dashboard/internal API ports, browser behavior, optional Docker/OmniRoute startup, timeouts, provider,
and local OmniRoute URLs. It rejects non-loopback service URLs and secret-like
fields. Copy [`.env.example`](.env.example) only when environment overrides are
needed; it contains placeholders, not credentials.

Assessment budgets and evidence settings remain in
[`cyberops-agent/configs/default.json`](cyberops-agent/configs/default.json)
and the existing `CYBEROPS_*` environment variables. The Python app does not
automatically source `.env`; export any needed values in the environment
before launching. The dashboard does not replace those controls.

## Security notes

- The dashboard and API bind to loopback by default and have no authentication.
  Do not expose them to a LAN or the internet. Browser-originated mutations
  require a same-origin CSRF token; the API also rejects cross-origin browser
  mutations.
- Attestation is required for every run; Tier 2 requires separate approval.
  Resolved IPs are validated and pinned. Private, reserved, and metadata
  targets remain blocked except for explicit, limited lab mode.
- Evidence records are hashed and can be verified with `cyberops verify`.
  Hashes detect accidental or partial tampering; they are not keyed signatures.
- Evidence and audit files are plaintext on disk. Keep the local account and
  data directory protected. Configure redaction/retention for your use case.
- OmniRoute is optional. Its API key is environment-only. A healthy HTTP
  endpoint does not guarantee a configured model; use the explicit provider
  check in the dashboard.
- Only assess systems you own or have written authorization to assess.

See the [local dashboard threat model](cyberops-agent/docs/security/LOCAL-DASHBOARD-THREATMODEL.md).

## Screenshots

Screenshots are not fabricated or included yet. Place reviewed dashboard
captures in [`screenshots/`](screenshots/); see its README for capture guidance.

## Documentation

- Architecture: [`cyberops-agent/docs/architecture/ARCHITECTURE.md`](cyberops-agent/docs/architecture/ARCHITECTURE.md)
- v0.3 architecture: [`cyberops-agent/docs/architecture/v0.3-ARCHITECTURE.md`](cyberops-agent/docs/architecture/v0.3-ARCHITECTURE.md)
- v0.3 implementation report: [`cyberops-agent/docs/architecture/v0.3-IMPLEMENTATION-REPORT.md`](cyberops-agent/docs/architecture/v0.3-IMPLEMENTATION-REPORT.md)
- v0.3 release notes: [`cyberops-agent/docs/architecture/RELEASE-NOTES-v0.3.0.md`](cyberops-agent/docs/architecture/RELEASE-NOTES-v0.3.0.md)
- v0.2.1 implementation report: [`cyberops-agent/docs/architecture/v0.2.1-IMPLEMENTATION-REPORT.md`](cyberops-agent/docs/architecture/v0.2.1-IMPLEMENTATION-REPORT.md)
- Security capabilities: [`cyberops-agent/docs/security/SECURITYCAPABILITIES.md`](cyberops-agent/docs/security/SECURITYCAPABILITIES.md)
- Security testing: [`cyberops-agent/docs/security/SECURITYTESTING.md`](cyberops-agent/docs/security/SECURITYTESTING.md)
- Threat model: [`cyberops-agent/docs/security/THREATMODEL.md`](cyberops-agent/docs/security/THREATMODEL.md)
- Dashboard threat model: [`cyberops-agent/docs/security/LOCAL-DASHBOARD-THREATMODEL.md`](cyberops-agent/docs/security/LOCAL-DASHBOARD-THREATMODEL.md)
- OmniRoute setup: [`omniroute/SETUP.md`](omniroute/SETUP.md)
- OmniRoute security: [`omniroute/SECURITY.md`](omniroute/SECURITY.md)

## Roadmap

**Implemented:** local CLI/dashboard, local lifecycle status, policy-gated
assessments, owned OmniRoute Compose start/stop, evidence browsing and
verification, audit activity, and provider connectivity checks.

**Planned:** authentication for shared/multi-user deployment, encrypted
evidence at rest, persistent background assessment jobs with live progress,
editable dashboard preferences and assessment defaults, and broader API /
dashboard integration coverage. CyberOps is currently a local single-operator
tool, not a hosted multi-user service.

## Tests

Run the offline suite from the app directory:

```bash
cd cyberops-agent
PYTHONPATH=src ../.venv/bin/python -m unittest discover -s tests -v
```

Tests use standard-library `unittest`; Docker and external service access are
not required for the suite. After `python3 run.py setup`, current result
(2026-12-10): **177 tests passed,
0 expected failures, 0 unexpected successes, and 0 unexpected failures.** One
legacy test performs best-effort DNS lookup.
