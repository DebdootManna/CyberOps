# CyberOps — Architecture (Agent 1)

> Historical v0.2.1 architecture. Its mock-first, deterministic workflow is
> superseded by the current OmniRoute agent described in
> [AGENT-RESET-IMPLEMENTATION.md](AGENT-RESET-IMPLEMENTATION.md). Retained for
> design history; it is not the current runtime contract.

Status: implemented v0.2.1 · 2026-12-10 (see v0.2.1 report)

## 1. Decision summary

| Question | Decision |
|---|---|
| Orchestration model | **Custom lightweight orchestration backend owned by this repo.** Deterministic code (router, policy gate, tool wrappers) decides what runs; an LLM provider may *suggest* a classification but can never widen scope, pick targets, or invoke tools directly. |
| Runtime coupling to OpenCode | **None.** Skills use the agentskills.io `SKILL.md` format so the same folders can also be loaded by OpenCode (project-local `opencode.jsonc` points at `./skills`), but the application performs its own discovery/validation and does not require OpenCode, its server, or its SDK at runtime. OpenCode global settings are untouched. |
| Backend language | **Python ≥3.11, stdlib-first core; FastAPI only as an optional thin API layer** (`pip install -e ".[api]"`). CLI is a first-class surface. |
| LLM provider | **Abstraction with a deterministic mock provider by default.** OmniRoute (`http://127.0.0.1:20128/v1`, OpenAI-compatible) is a future opt-in via env config only — never called during development/tests, no credentials in code. |
| MCP | **Deferred, designed-for.** Internal tools are registered in an allowlist registry with typed arguments/results, which maps 1:1 onto MCP tools later. No MCP server/framework is added now (would be unused surface on an 8 GB host). |
| Data stores | **None beyond local files.** Evidence JSON + JSONL audit log under a configured data dir (git-ignored). No DB, no vector store, no embeddings/RAG (explicitly out of scope). |

## 2. Why not the alternatives (trade-offs considered)

### 2.1 OpenCode SDK / server as the application runtime — rejected for runtime, kept for authoring

- OpenCode is a *development* agent harness. Its skills system (verified at
  <https://opencode.ai/docs/skills>) discovers `SKILL.md` folders, advertises
  ID+name+description, and injects the body on `skill` load. That is a prompt
  mechanism, not an execution/policy boundary: as Agent 2 documented, V2 does
  not enforce spec naming/description limits, and a loaded skill is trusted
  text steering a model that holds tool permissions.
- Building CyberOps *on* OpenCode's server/SDK would (a) couple a security
  product to a dev tool's permission UX, (b) put attestation/egress/evidence
  enforcement in config that a prompt-injected skill could argue around, and
  (c) still require us to write the wrappers, validation and reporting — the
  actual product logic. We would own the hard parts anyway, plus their coupling.
- What we keep: the **same skill folders** are OpenCode-loadable (project-local
  `opencode.jsonc`: `skills: ["./skills"]`, `skill` permissions `ask` for the
  two Tier-2 skills, `allow` for offline/Tier-0-1). Developers can use OpenCode
  to *work on* CyberOps with its skills advertised; the shipped app stands alone.
  Global OpenCode config is never modified.

### 2.2 Node.js/TypeScript backend — rejected

- The three phase-1 capabilities are TLS/HTTP/DNS clients. Python's stdlib
  (`ssl`, `http.client`, `socket.getaddrinfo`, `ipaddress`, `hashlib`) gives
  structured, pinned-IP handshakes with **zero installs** — decisive on this
  host (FastAPI is not even installed yet; Node would not help: `tls` APIs do
  not expose minimum-version floor probing as cleanly, and certificate-chain
  detail is poorer). Python is also where Agent 2's recommended wrapper
  approach (`http.client`+`ssl`, or argument-array `dig`) lands naturally.
- Cost accepted: Python is not our UI language (none shipped yet) and is
  slower — irrelevant at ≤1 request / ≤20 handshakes per run.

### 2.3 Heavy agent frameworks / Flowise / LangChain-class — rejected

Brief forbids modifying/installing Flowise; more generally a visual/graph
framework would obscure the policy gate (the one component that must be
auditable line-by-line) and add dependency mass an 8 GB M2 does not need.
Our orchestrator is ~200 lines of explicit sequence: parse → policy-check →
attest → run allowlisted tool → persist evidence → report.

### 2.4 Python/FastAPI vs bare stdlib http.server

FastAPI/Pydantic give a typed API quickly but are a *new install* here and
would make core tests depend on them. Resolution: **core = stdlib only**
(ledger, validation, tools, reporting all testable with `python -m unittest`
and zero installs); `api/app.py` imports FastAPI lazily and fails with install
instructions if absent. `pyproject.toml` declares `[api] = fastapi, uvicorn`
as the only optional dependencies. Swapping the HTTP layer later touches one
file because handlers call the same `Orchestrator`.

## 3. Component design

```text
user ──► CLI / FastAPI ──► Orchestrator ──► Router (deterministic NL parse)
                                  │                 ▲ optional suggestion only
                                  │            LLMProvider (mock | omniroute)
                                  ▼
                         Policy gate: attestation? tier? target validation?
                                  ▼
                    ToolExecutor (allowlist, argv-array, timeout, caps)
                       │              │               │
                 passive-recon   http-security   tls-analysis   (stdlib ssl/http)
                                  ▼
                    EvidenceRecord(s) ─► EvidenceStore (+sha256) ─► AuditLog (JSONL)
                                  ▼
                    Reporter: structured JSON + Markdown (citations, not-checked)
```

| Component | Module | Responsibility |
|---|---|---|
| Config | `config.py`, `configs/default.json` | Typed settings; defaults in JSON, env overrides (`CYBEROPS_*`), no secrets in files |
| Models | `models.py` | `Authorisation`, `Finding`, `EvidenceRecord`, `Plan`, `RunOutcome` dataclasses (JSON-serialisable) |
| Sanitisation | `sanitize.py` | Length-cap + control-char-strip every untrusted string before it reaches evidence/models |
| Target validation | `validation/target.py` | Strict parse (https/443, no creds/fragment/userinfo/leading-dash), resolve-and-pin, refuse private/reserved/CGNAT/loopback/link-local/multicast unless explicit lab opt-in |
| Skill registry | `skills/registry.py` | Discover `skills/*/SKILL.md`, parse frontmatter (own YAML-subset parser, no PyYAML), validate vs agentskills spec, progressive disclosure: metadata list → body on demand; `cyberops.json` manifest carries machine-readable capability/tier/tool/triggers |
| LLM providers | `providers/` | `LLMProvider` protocol; `MockProvider` (deterministic, = router rules); `OmniRouteProvider` (OpenAI-compatible, stdlib `urllib`, env-only config, **off by default**, result validated before use) |
| Router | `orchestration/router.py` | Extract exactly one target; keyword-score intents → capability list; active-scan intents (port scan/brute-force/fuzz/–allow-active patterns) → refusal plan; ambiguity → clarify, never guess a target |
| Orchestrator | `orchestration/engine.py` | The policy gate: attestation required for *every* capability run, tier ceiling, sequential execution, evidence+audit per run, assembled report |
| Tool executor | `tools/executor.py` | Allowlist registry → resolved absolute binary (or `python` in-process tools); `subprocess` argv arrays only (`shell=False`), timeout, stdout cap, minimal env. In-process tools are functions with typed args — same contract |
| Passive recon | `tools/passive_recon.py` | RDAP (HTTPS), DNS baseline (`dig` via executor, `socket` fallback), crt.sh CT (bounded, cached by caller), wildcard probe, confidence grading. Degrades honestly per-source |
| HTTP security | `tools/http_security.py` + `tools/catalogues.py` | One budgeted request, pinned IP + SNI, ≤5 same-host https redirects re-validated per hop, body discard-counted, transparent UA; pure catalogue checks → findings |
| TLS analysis | `tools/tls_analysis.py` | Budgeted ordinary handshakes (default + TLS 1.3/1.2/1.1/1.0 floor), cert validation/SAN/expiry/key checks; handshake count recorded; no exploit probes exist in code |
| Evidence/audit | `evidence/store.py`, `audit.py` | Per-run JSON with `raw_output_sha256`, timestamps (UTC), authorisation record, resolved-address checks; append-only JSONL audit incl. refusals |
| Reporting | `reporting/report.py` | JSON + Markdown per `security-reporting` skill: citations `run_id`+hash, severity basis, mandatory not-checked, leads labelled as leads, assumptions labelled `[ASSUMED]` |
| API | `api/app.py` (optional) | `GET /health`, `GET /skills`, `GET /skills/{id}`, `POST /commands` (NL command + explicit attestation fields), `POST /assessments` (direct capability+target) |
| CLI | `cli.py` | `skills`, `plan` (dry-run, zero contact), `run`, `report`. Attestation is an explicit `--attest --attester NAME` pair; `--allow-private-lab` is the only way private targets are accepted |

### Skill selection (Phase 4)

Two-layer, deterministic-first:

1. `cyberops.json` manifests declare `capability`, `contact_tier`, `triggers[]`,
   `excludes[]`, `tool`, `permission`. The router scores the command against
   triggers/excludes; ties or no match → clarification, except the generic
   "assess / weaknesses" case which maps to http+tls with an `[ASSUMED]` note.
2. A configured LLM provider may *also* propose a capability; the proposal is
   accepted only if it is in the registry, matches the extracted target, and
   does not exceed the deterministic plan's tier. Provider failure/dissent →
   deterministic plan stands, dissent noted in the plan. The provider never
   receives tool-execution authority.

## 4. Security invariants (enforced in code, tested)

1. **No attestation, no contact.** Every run path (CLI/API/engine) requires a
   recorded `Authorisation{target, attester, attested_at, statement}` matching
   the validated target. Refusals are audit-logged. Tests assert zero network
   calls on refusal (injected transport that records calls).
2. **No shell, ever.** Subprocesses use argv arrays with resolved absolute
   binary paths; targets starting with `-` are rejected at validation; the
   executor's allowlist is the only source of executables (`dig` only in v0.1).
3. **Egress allowlist by construction.** Tier 0–1: RDAP host, crt.sh, public
   resolver (via `dig` system config). Tier 2: exactly the validated target
   IP on 443. No other destinations exist in code; no API keys anywhere in v0.1.
4. **Budgets in code, not prose:** HTTP ≤1 initial request + ≤5 redirects,
   64 KB body cap, 10 s timeouts; TLS ≤20 handshakes (default probe set = 5);
   CT ≤500 names; DNS ≤14 queries (apex set + wildcard + candidates capped).
5. **Untrusted data stays data:** all strings from DNS/HTTP/TLS/RDAP pass
   `sanitize_text` (cap 512 chars, control chars stripped) before evidence,
   findings, or any future prompt. Instruction-shaped text is quoted, flagged
   in `suspicious_data` notes where detected, never followed.
6. **Findings ≠ hypotheses:** `Finding.observed` quotes evidence;
   interpretations use "indicates"; recon inventory uses Confirmed/Probable/
   Unconfirmed grading (inventory and attribution separately); every finding
   carries `evidence_ref` = `run_id` + `raw_output_sha256`.
7. **Tier 3 does not exist** in v0.1: no active tool function is registered,
   and the router refuses active-scan intents. Adding Tier 3 later requires a
   new capability + its own authorisation UX (per SECURITYCAPABILITIES §8),
   not a flag on an existing tool.

## 5. OmniRoute integration path (future, designed not built)

`providers/omniroute.py` implements the `LLMProvider` protocol against an
OpenAI-compatible endpoint (`POST {base_url}/chat/completions`) using stdlib
`urllib`, configured solely by env: `CYBEROPS_LLM_PROVIDER=omniroute`,
`CYBEROPS_OMNIROUTE_BASE_URL` (default `http://127.0.0.1:20128/v1`),
`CYBEROPS_LLM_MODEL`, `CYBEROPS_LLM_API_KEY` (env/secret store only — code
contains no key material and refuses to send unauthenticated requests if a
key is required by config). Initial development used only the mock provider;
the OmniRoute provider is unit-tested with a fake opener (no network).
Integration later = set env + restart; no application rewrite, because the
orchestrator only ever calls `provider.suggest_plan()` / `provider.summarise()`.

## 6. MCP integration path (future)

The executor registry (`name → callable(binary|function), arg schema, tier`)
is deliberately MCP-shaped: each entry becomes one MCP tool with the same
typed arguments when an MCP surface is added. Skills' `cyberops.json`
`tool` field already names these. Until then, CLI/API are the only surfaces —
smaller attack surface on an 8 GB dev host.

## 7. Testing strategy

`python -m unittest discover -s tests` — stdlib `unittest`, zero installs,
zero network: fake resolvers/transports/openers are injected; the one
end-to-end lab check (local self-signed HTTPS server on 127.0.0.1 with
`--allow-private-lab`) is manual and documented in README, never a CI test
against third parties. Acceptance tests from INITIALSKILLCATALOG §"Suggested
acceptance tests" map to: skill validation tests, refusal tests (attestation,
private-IP, active-intent), injection-sanitisation tests, evidence-hash tests,
budget tests (TLS handshake count, HTTP redirect cap).

## 7a. v0.2 addendum (2026-12-10)

- **Skill execution contract**: manifests declare `inputs`/`outputs`;
  `capability` must equal the skill id. All resolution goes through
  `skills/execution.py::resolve_skill` (fail-closed: unknown/`deny`/
  tier-mismatch refuse). SKILL.md prose has no execution authority.
- **Approval gate**: `permission: ask` skills require explicit approval
  (`--approve-tier2` / API `approved`) in addition to attestation; both are
  recorded (`Approval` + `Authorisation`) in evidence and audit.
- **Evidence lifecycle**: configured literal redaction terms are applied to
  evidence/audit *before* hashing; `evidence_retention_days` + `cyberops
  prune` (dry-run by default) manage retention. Audit is schema-v1 JSONL and
  write failures surface in `RunOutcome.audit_errors` (previously silent).
- **Reporting**: methodology block + per-finding timestamps; deterministic
  JSON (`sort_keys`); self-contained escaped HTML renderer
  (`reporting/html_report.py`, CLI `--html`, API `report_html`).
- Tool-boundary sanitisation now applies even to injected transports/probes
  (HTTP headers, TLS cert fields), not only to the default transports.

## 7b. v0.2.1 addendum (2026-12-10)

All 18 audit findings (V-01…V-18) are now fixed and regression-tested
(155 tests, zero expected failures): strict OmniRoute URL parsing, env-only
credentials, config validation/clamps, UA CRLF guard, shared-cert and
dig-argv hardening, full-record evidence hash + `verify` command, run-id
path validation, exact-host report matching, Markdown/HTML injection
neutralisation, TLS budget-vs-failure distinction, lab-verification scoping
per pinned IP, shared injection heuristic, bounded response reads,
values-only Finding redaction, non-canonical-IP rejection, and embedded-IPv4
(mapped/6to4/Teredo/NAT64 incl. local-use) metadata blocking. The CVSS
advisory skill gained a real offline invocation (`cyberops cvss`, vector +
FIRST link, never a numeric score); the HTTP catalogue gained a CORS
wildcard/credentials observation. See `v0.2.1-IMPLEMENTATION-REPORT.md`.

## 8. Open decisions carried forward (not blocking v0.1)

- Project licence TBD by owner (skill frontmatter says so explicitly).
- HTTP redirect policy adopted: same-host https + http→https upgrade only;
  cross-host = stop-and-report (SECURITYCAPABILITIES §5 recommendation).
- Severity catalogue defaults in `tools/catalogues.py` are v0.1 proposals for
  owner sign-off (header→severity mapping, OWASP WSTG/ASVS cited as basis).
- Evidence retention/redaction defaults: evidence dir is git-ignored
  (`data/`), RDAP personal data minimised (registrar/dates/status only).
- Lab-target story: local containers/self-signed loopback server (tested
  manually); a `tests/lab/` fixture server is the next milestone candidate.
