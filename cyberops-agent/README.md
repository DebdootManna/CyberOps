# CyberOps agent

The default app entry point is the repository-level `python3 run.py`. This
package contains the Python assessment agent, an authenticated OmniRoute
client, an Agent Skills registry, bounded web tools, evidence/audit storage,
and JSON, Markdown, and HTML reporting.

## Run

From the repository root, export the mandatory OmniRoute configuration. The
application does not load `.env` files:

```bash
export OMNIROUTE_BASE_URL=http://127.0.0.1:20128/v1
export OMNIROUTE_MODEL='your-available-model-id'
export OMNIROUTE_API_KEY='your-local-OmniRoute-key'
python3 run.py
```

The CLI checks Docker and the existing Compose deployment, confirms
OmniRoute health, authenticates, verifies the configured model is advertised,
and proves function calling before target contact. It refuses to continue if
the gateway, credentials, model, or tool-call canary fails. There is no
production mock fallback.

For the included local-only target, run `python3 run.py --lab`. This starts a
temporary loopback HTTPS site and still uses real OmniRoute inference. Tests
use isolated fake model responses and temporary loopback servers.

## Workflow and limits

The operator supplies a target URL, exact authorized host scope, assessment
mode, and named authorization attestation. The agent validates and resolves
the scope, performs initial DNS/HTTP/TLS/robots/sitemap reconnaissance, then
uses one structured OmniRoute function call per turn to select skills and
bounded checks from actual observations. Skill metadata is loaded first; full
instructions and reference resources are loaded on demand. Skills do not
grant tool permissions.

Only registered read-only tools are available. HTTP is GET-only, same-origin,
IP-pinned, rate-limited, size-limited, and budgeted. Query strings are not
fetched. Forms are inventoried, never submitted. JavaScript is inspected as
static text; public OpenAPI routes are inventoried without invoking their
operations. No browser execution, authentication, fuzzing, exploitation,
brute force, or denial-of-service tests are performed. The private-address
opt-in is loopback-only.

Deterministic HTTP findings are reported as confirmed observations, not
confirmed exploitability. Model interpretations remain potential and must
cite actual observation IDs, impact, remediation, and their responsible
activated skill. Reports include crawl coverage, request/iteration budgets,
inconclusive checks, unsupported checks, and evidence hashes.

## Configuration and data

Canonical environment variables:

- `OMNIROUTE_BASE_URL` (default `http://127.0.0.1:20128/v1`)
- `OMNIROUTE_API_KEY` (required, environment only)
- `OMNIROUTE_MODEL` (required, exact ID from authenticated `/v1/models`)

Optional `CYBEROPS_*` aliases are retained for compatibility. Runtime data is
under `data/`; it includes reports, evidence JSON, and append-only audit JSONL.
It can contain assessment details, so protect the local account and data
directory. Cookie values and query values are omitted from recorded results.

## Tests

Run from this directory:

```bash
PYTHONPATH=src ../.venv/bin/python -m unittest discover -s tests -v
```

Current result: **184 tests, 184 passing, 0 expected failures, 0 unexpected
successes, and 0 unexpected failures.** One legacy permission-denial message
was aligned with its existing test contract. TLS timeout results are checked
as inconclusive rather than protocol refusals or certificate failures. No test
makes an external assessment request or requires real OmniRoute credentials.

## Compatibility notes

The package version remains `0.2.1` pending a release review of the changed
CLI entry point and assessment workflow. The older `cyberops.cli`, ASGI API,
dashboard, and supervisor are retained for compatibility and historical use;
they do not implement the new dynamic agent loop. Use the root `python3
run.py` entry point for the actual agent workflow.
