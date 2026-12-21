# CyberOps

CyberOps is a proof-of-concept AI agent for bounded, read-only web security
assessments. Its default entry point is `python3 run.py`. The agent requires
the existing local OmniRoute deployment, uses its OpenAI-compatible model and
tool-call API, and fails closed when the gateway, selected model, or tool
calling is unavailable.

## Run an assessment

Requirements: Python 3.11+, Docker Engine, the existing `omniroute/` Compose
deployment, and an OmniRoute model configured to support function calls. The
root `run.py` checks Docker, starts the existing Compose project only when it
is absent, waits for health, authenticates, lists models, sends a forced
tool-call canary, and runs a representative free-choice planning probe with
the full assessment tool schemas before contacting the target.

### Create the Python environment

Run these commands from the repository root. Check that the selected Python
is version 3.11 or newer before creating the virtual environment:

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate
```

Use the OpenAI-compatible `/v1` base path shown in OmniRoute's Quick Start;
do not use `/api/v1`. `OMNIROUTE_API_KEY` is an OmniRoute client key created
under **API Keys**, separate from Gemini or Mistral provider credentials. If
OmniRoute is reinitialized, create a new client key and replace the old value.

### Load OmniRoute settings and run

CyberOps does not load `.env` automatically. On first setup, copy the example
and edit it to uncomment and fill in the three `OMNIROUTE_*` values. Do not
overwrite an existing `.env` that contains your local settings.

```bash
cp .env.example .env
# Edit .env and set OMNIROUTE_BASE_URL, OMNIROUTE_MODEL, and OMNIROUTE_API_KEY.
# Optional: OMNIROUTE_REASONING_EFFORT (default low; none/empty disables it).
chmod 600 .env
set -a; source .env; set +a
python run.py
```

The `source` command exports the values from `.env` into the current shell.
Run it again in each new terminal before running CyberOps.

### Repair a broken virtual environment

After a Homebrew Python upgrade or reinstall, an existing `.venv` can still
point to the old Python framework and fail with `dyld: Library not loaded`.
Recreate only the ignored virtual environment, using an installed Python
3.11+ interpreter. If `python3` is not that interpreter, substitute an
installed command such as `python3.14`.

```bash
deactivate 2>/dev/null || true
python3 --version
python3 -m venv --clear --copies .venv
source .venv/bin/activate
```

`--clear` replaces files inside `.venv` only; it does not modify `.env`,
OmniRoute data, or assessment reports. Then load `.env` as shown above.

Provide the target URL, exact authorized host scope, assessment mode, explicit
authorization, and an attester name when prompted. No wildcard host scope is
accepted. Reports and integrity evidence are written under
`cyberops-agent/data/assessments/` and `cyberops-agent/data/evidence/`; audit
events are recorded in `cyberops-agent/data/audit.jsonl`.

For the intentionally vulnerable loopback demo, run `python3 run.py --lab`.
It starts a temporary HTTPS website on `127.0.0.1`, uses no external target,
and cleans up its temporary certificate and server on exit. It still requires
the real OmniRoute key and model; automated tests use a test-only fake model.

## What the agent does

- Validates the target against the exact authorized host and checked IPs.
- Captures DNS records where the fixed `dig` allowlist is available, an HTTP
  response, TLS details for HTTPS, and `robots.txt` / `sitemap.xml`.
- Uses a bounded same-origin crawler and an LLM-directed function-call loop
  to choose relevant skills and subsequent checks from recorded observations.
- Uses skills that follow the [Agent Skills specification](https://agentskills.io/specification).
  Names and descriptions are discovered first; full instructions and resources
  load only when the model activates that skill. Skills never grant permission
  or execution rights.
- Records deterministic HTTP header/cookie observations separately from
  potential model interpretations. Findings cite actual observation IDs.
- Produces JSON, Markdown, and HTML reports with attack-surface inventory,
  skills, checks, coverage, findings, limitations, and evidence hashes.

The tool registry offers only bounded GET requests, same-origin crawling,
DNS/TLS inspection, static JavaScript parsing, public OpenAPI discovery,
deterministic header/cookie analysis, and evidence recording. Forms are never
submitted; query-bearing links are inventoried with values redacted and are
not fetched; API operations are not executed; JavaScript is not run. Private
addresses are refused except for an explicit loopback-only lab run. External
dependency hosts are recorded but never contacted.

Every assessment is bounded by iteration, request, depth, page, timeout,
response-size, and duration limits. This is not a comprehensive vulnerability
scanner: it does not authenticate, execute browser-rendered applications,
test access control, exploit, fuzz, brute force, or perform denial-of-service
testing. A recorded configuration weakness is not automatically a confirmed
exploitable vulnerability.

## Skills and source provenance

The initial skill set covers passive reconnaissance, HTTP and TLS analysis,
reporting, CVSS advisory, website reconnaissance, API review, client-side
review, and session review. The new web assessment skills are authored in this
repository. Reviewed OWASP references and their commit/license pins are listed
in [`sources.lock.json`](cyberops-agent/skills/sources.lock.json). Bundled
third-party scripts are not executed. Reference sources include the
[OWASP Web Security Testing Guide](https://github.com/OWASP/wstg) and
[OWASP Cheat Sheet Series](https://github.com/OWASP/CheatSheetSeries).

## Tests

From `cyberops-agent/`:

```bash
PYTHONPATH=src ../.venv/bin/python -m unittest discover -s tests -v
```

The suite uses fake model responses only in tests and an ephemeral loopback
site; it does not call public assessment targets or require OmniRoute
credentials. See the current test summary in
[`cyberops-agent/README.md`](cyberops-agent/README.md).

## Retained preview components

The earlier v0.3 launcher, supervisor, dashboard, and fixed-capability API
remain in the repository for compatibility and historical reference. The
default `python3 run.py` assessment path is the agent CLI above. The earlier
dashboard does not yet visualize the dynamic agent loop and should not be
treated as the agent interface.

There are two assessment paths:

- **Active agent (recommended):** `python3 run.py` with no subcommand →
  `cyberops-agent/src/cyberops/agent/cli.py`. OmniRoute is mandatory; Mock
  providers are for automated tests only and are never a production
  fallback.
- **Legacy stack:** `python3 run.py start|stop|restart|status|doctor|setup|
  logs` reaches the launcher/supervisor/dashboard, and the package-level
  `cyberops.cli` reaches the older fixed-capability orchestrator. Neither
  implements the model-directed agent loop.

Package metadata remains `0.2.1`. Review command and API compatibility before
choosing a release version for this agent reset.
