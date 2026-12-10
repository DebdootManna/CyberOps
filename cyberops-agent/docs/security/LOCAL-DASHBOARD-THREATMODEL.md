# Local dashboard and supervisor threat model

## Assets and trust boundary

The dashboard submits assessments and controls the locally supervised API and
optional OmniRoute Compose project. Protected assets include target scope,
authorization decisions, evidence and audit records, provider configuration,
and local services. The manager is served on loopback; the supervised API is
bound to a second fixed loopback port. Both are intended for one operator on
the local machine.

## Threats and controls

- **Remote browser or LAN access:** configuration rejects non-loopback public
  binds; the API child also binds only to `127.0.0.1`. No reverse proxy or
  authentication is provided. Do not expose either port outside the machine.
- **Cross-origin browser requests:** manager POST requests require an exact
  same-origin `Origin` and per-manager CSRF token. The proxy forwards only to
  the fixed loopback API and the API child checks the shared token again. No
  permissive CORS middleware is enabled.
- **Arbitrary command execution:** controls expose fixed start/stop/restart
  operations only. Docker is invoked with argv arrays and the repository's
  fixed Compose file; user input is never interpolated into a shell command.
- **Stopping unrelated services:** the manager signals only the API process
  it created. OmniRoute shutdown requires UI confirmation and occurs only if
  this manager recorded that it started the Compose project. Pre-existing
  OmniRoute and Docker Desktop instances are left running.
- **Assessment scope bypass:** dashboard requests pass to the existing
  orchestrator. Attestation, Tier 2 approval, target validation, policy
  limits, evidence, and audit behavior remain authoritative.
- **Secret exposure:** status/settings APIs return configuration booleans,
  never secret values or the environment. Provider errors are reduced to
  exception type and guidance. The CLI shutdown token is held in ignored
  runtime state with user-only permissions where supported and is not passed
  to the API child.
- **Local user or process with account access:** loopback and CSRF do not
  protect against another process running as the same user. Evidence and
  audit records remain plaintext; account and filesystem protections are
  assumed.
- **Provider inference:** routine health polling sends no model request. Only
  an explicit provider check sends a short connectivity prompt. Normal
  assessment provider use remains suggestion-only and cannot widen policy.
- **Supervisor crash:** if the manager is forcibly terminated while its API
  child is still alive, a subsequent launcher refuses to claim or kill that
  PID. The operator must inspect and stop that specific process before
  restarting the launcher.

## Operational assumptions

Use a trusted local account and keep both configured ports loopback-only.
Never publish them through Docker, a tunnel, or reverse proxy without adding
authentication and revisiting this threat model. Runtime state and logs live
under the Git-ignored `cyberops-agent/data/` directory. `python3 run.py stop`
shuts down the manager and its owned API/OmniRoute processes; the dashboard's
CyberOps Stop button stops only the API child so the manager remains available
for a later start.
