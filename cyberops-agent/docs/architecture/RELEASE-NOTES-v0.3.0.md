# CyberOps v0.3.0 — productization preview

> Historical release notes. This preview is superseded by the current agent
> workflow described in [AGENT-RESET-IMPLEMENTATION.md](AGENT-RESET-IMPLEMENTATION.md).

## Added

- Root `run.py` lifecycle commands for start, stop, restart, status, doctor,
  setup, and logs.
- Persistent loopback manager with a separate supervised API child; the
  dashboard stays available while the API is stopped.
- Dashboard overview, service health, assessment form, evidence integrity and
  findings, report downloads, audit activity, and provider settings/check.
- Optional launcher-owned OmniRoute Compose start/stop with ownership tracking.
- Root project configuration and placeholder-only environment example.
- Explicitly confirmed setup for a repository-local virtual environment and
  the existing optional API extra.

## Security and compatibility

- The existing CLI and assessment engine remain in place. Dashboard
  assessments use the same policy-gated orchestrator.
- Default provider is mock; Docker and OmniRoute remain optional. Automatic
  Docker startup is disabled by default.
- The manager and API have no authentication; both bind to loopback. Browser
  mutations require same-origin CSRF validation.
- Evidence remains plaintext on disk. The release does not claim hosted or
  multi-user readiness.
- Core dependencies are unchanged. The dashboard uses the existing
  FastAPI/Uvicorn optional extra.
- This is a preview: package/runtime/User-Agent/tool metadata remains at
  `0.2.1`. Synchronize those version sources to `0.3.0` before publishing.

## Verification status

See `v0.3-IMPLEMENTATION-REPORT.md` for exact test counts and environment
limits. The ASGI request contract and a controlled loopback
assessment-to-report/API-child lifecycle smoke test passed. Visual browser
spot-check covered the Overview, Services, and Assessment pages; broad
responsive testing and cross-platform process testing remain unverified.
