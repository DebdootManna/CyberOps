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
proves function calling, and runs a representative planning probe with the
full tool schema set before target contact. It refuses to continue if the
gateway, credentials, model, or either readiness probe fails. There is no
production mock fallback. Requests forward a bounded `reasoning_effort`
(default `low`) so free tool selection cannot spend unbounded hidden
reasoning; set `OMNIROUTE_REASONING_EFFORT` to `none` or empty to omit the
field entirely. Unsupported or non-string values are rejected at config load.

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
confirmed exploitability. Every finding carries provenance: `owning_skill`
(the guidance category), `origin` (`deterministic_catalogue` or
`model_interpretation`), and whether that skill was actually activated
during the run; the legacy `skill` field mirrors `owning_skill` and must
not be read as proof of activation. Model interpretations remain potential
and must cite actual observation IDs, impact, remediation, and their
responsible activated skill. Reports include crawl coverage,
request/iteration/page budgets, per-check source (bootstrap vs
model-directed) and outcome, inconclusive checks, unsupported checks, and
evidence hashes. The CLI exits 0 only when the agent loop finished *and*
required coverage was satisfied; a finished-but-partial assessment exits
non-zero.

## Configuration and data

Canonical environment variables:

- `OMNIROUTE_BASE_URL` (default `http://127.0.0.1:20128/v1`)
- `OMNIROUTE_API_KEY` (required, environment only)
- `OMNIROUTE_MODEL` (required, exact ID from authenticated `/v1/models`)
- `OMNIROUTE_REASONING_EFFORT` (optional, default `low`; supported values are
  `minimal`, `low`, `medium`, `high`, `xhigh`, `max`. `none` or empty omits the
  OpenAI-compatible `reasoning_effort` field entirely; other values fail config)
- `CYBEROPS_LLM_REASONING_EFFORT` (optional alias; `OMNIROUTE_*` takes
  precedence when both are set)

Optional `CYBEROPS_*` aliases are retained for compatibility. Runtime data is
under `data/`; it includes reports, evidence JSON, and append-only audit JSONL.
It can contain assessment details, so protect the local account and data
directory. Cookie values and query values are omitted from recorded results.

## Tests

Run from this directory:

```bash
PYTHONPATH=src ../.venv/bin/python -m unittest discover -s tests -v
```

Current result: **301 tests, 300 passing, 1 skipped, 0 failures.** (The skip
is a pre-existing optional-dependency skip.) No test makes an external
assessment request or requires real OmniRoute credentials; model responses
in tests are scripted fakes and targets are ephemeral loopback servers.

## Two assessment paths (active vs legacy)

CyberOps retains two distinct assessment paths. Only one is the current,
recommended workflow:

- **Active agent path (recommended).** Entry point: repository-root
  `python3 run.py` (no subcommand), which launches
  `cyberops.agent.cli` → `AssessmentAgent`. OmniRoute with the configured
  model is mandatory here; the run fails closed if the gateway, model, or
  tool calling is unavailable. There is no production mock fallback —
  `MockProvider` and the scripted fakes exist for automated tests only.
  This path produces the JSON/Markdown/HTML assessment reports.
- **Legacy orchestration path (retained for compatibility/history).**
  Entry points: the root launcher subcommands (`python3 run.py start|stop|
  …`, which reach the supervisor/dashboard stack) and the package CLI
  `cyberops.cli` (planner/orchestrator over the fixed capability tools).
  The launcher, supervisor, dashboard, and ASGI API components belong to
  this legacy stack; they do not implement the dynamic model-directed
  agent loop and should not be treated as the agent interface.

The package version remains `0.2.1` pending a release review of the changed
CLI entry point and assessment workflow. Historical design documents under
`docs/architecture/` (v0.1–v0.3) describe earlier iterations and are marked
as such; `AGENT-RESET-IMPLEMENTATION.md` describes the active agent reset.
