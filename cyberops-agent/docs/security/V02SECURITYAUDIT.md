# v0.2 Independent Security Audit — Findings & Agent 1 Handoff

> **Superseding status (2026-12-10):** this document preserves the original
> audit findings, severity-at-discovery labels, and point-in-time handoff
> language below. All 18 listed findings were subsequently closed in v0.2.1;
> the V-18 fix includes local-use NAT64 `64:ff9b:1::/48`. The 155-test v0.2.1
> baseline had zero expected failures. See `SECURITYTESTING.md` for the
> current productization suite and `THREATMODEL.md` for the current controls.

> Auditor: Agent 2 (security research/testing). Implementation: Agent 1.
> Method: full code read of `src/cyberops/**`, `skills/**`, configs, and
> existing tests; baseline test run; targeted offline probes; new
> deterministic security suites (no installs, no live targets).
> Baseline at audit start (after Agent 1's in-flight v0.2 edits landed):
> **50 pre-existing tests passing**. After Agent 2 additions (see
> `SECURITYTESTING.md`): **127 tests, OK, with 19 expected failures** —
> each expected failure is a confirmed defect below, kept green by design
> until Agent 1 fixes it (then it flips to unexpected-success and must be
> unmarked). Concurrent-edit note: Agent 1 was actively editing this tree
> during the audit (11:03–11:08); findings were re-verified against the
> code as of the final test run. No Agent-1-owned file was modified by
> Agent 2.

## Executive summary

The v0.2 security posture is fundamentally sound: attestation + Tier-2
approval gates fail closed before tool construction, the provider cannot
widen scope, targets are pinned and re-validated per redirect hop, the
executor is allowlist/argv-only, manifests fail closed at discovery, and
audit failures are now surfaced instead of swallowed. **No High/Critical
vulnerability was confirmed.** 18 findings (V-01…V-18) are Medium or Low;
all are reproducible offline via the cited tests. Nothing below requires
architecture change — each fix is local to the named Agent-1 module.

## Fix status — 2026-12-10 security pass (Agent 1)

**Fixed and regression-tested:** V-01, V-03, V-06, V-07, V-09, V-12, V-16, V-18.
Each flipped its Agent-2 expected-failure test to unexpected-success on the
source fix; markers were then removed per `SECURITYTESTING.md` protocol and
the tests retained as regression tests. Three assertions encoding the old
result+errors-only hash scheme were updated to the new full-record scheme
(`test_security_evidence.py` ×2, `test_v02.py` ×1) — no test deleted/weakened.
Agent 2 then independently verified all eight fixes with an adjacent-bypass
suite (`tests/test_security_verification_v021.py`, 14 tests, all passing).
That verification surfaced the V-18 NAT64 `/48` residual above (fixed).
**Suite after fixes + verification + NAT64 follow-up: 145 tests, OK
(11 expected failures remain).**

| ID | Status | Fix (module) |
|---|---|---|
| V-01 | ✅ Fixed | `providers/omniroute.py` — urlsplit hostname-exact loopback check, userinfo rejected |
| V-03 | ✅ Fixed | `config.py` — `llm_api_key`/`project_root` excluded from JSON config loading |
| V-06 | ✅ Fixed | `tools/passive_recon.py` — strict candidate/CNAME validation before DNS calls + dig argv guard |
| V-07 | ✅ Fixed | `models.py` — hash over full record minus hash/refs (scheme change; pre-fix files must be regenerated to verify) |
| V-09 | ✅ Fixed | `orchestration/engine.py` — exact parsed-hostname matching in `_report_only` |
| V-12 | ✅ Fixed | `tools/http_security.py`, `tools/tls_analysis.py` — lab verify bypass scoped to private pinned IPs |
| V-16 | ✅ Fixed | `reporting/report.py` — evidence_ref always recomputed from record |
| V-18 | ✅ Fixed | `validation/target.py` — embedded-IPv4 (mapped/6to4/Teredo) checked recursively |
| V-02, V-04, V-05, V-08, V-10, V-11, V-13, V-14, V-15, V-17 | ⏳ Open (Low) | Unchanged; tests remain expected-failure |

Verification probes beyond the suite: mapped-metadata blocked in lab mode
while mapped-loopback lab access still works; TLS verify probe present for
lab+public, absent for lab+private; `_dmarc` queries unaffected by V-06 guard.

### V-18 residual — NAT64 local-use prefix `64:ff9b:1::/48` (fixed, follow-up)

Reported by Agent 2 during independent verification: the RFC 6052 local-use
NAT64 prefix embeds IPv4 in bits 48–79 (e.g. `64:ff9b:1:a9fe:a9fe::` encodes
169.254.169.254), is `is_private`, and was **allowed in lab mode** before this
follow-up (non-lab was already blocked). Fix (`validation/target.py`):
`64:ff9b:1::/48` added to `_BLOCKED_NETS`; `_embedded_ipv4s()` now extracts
the embedded IPv4 for both NAT64 forms (/48: packed bytes 6–9; well-known
/96: bytes 12–16) and subjects it to the same recursive checks; unspecified
addresses (`0.0.0.0`/`::`) are no longer lab-exempt. Regression tests:
`Nat64LocalUseTests` in `tests/test_v02.py` (metadata blocked both modes,
loopback/private lab-usable, public blocked non-lab, unspecified blocked).
Behaviour matrix verified by probe + suite: /48 metadata blocked both modes,
/48 loopback+private lab-allowed, /96 unchanged. **Suite: 145 tests OK
(11 expected failures remain).** Agent 2 independent re-verification
requested (adjacent cases for their verification suite welcome).

## Documentation & severity reconciliation (2026-12-10)

- **Remaining severities — unchanged, all Low.** The ten still-open findings
  (V-02, V-04, V-05, V-08, V-10, V-11, V-13, V-14, V-15, V-17; 11 tests —
  V-04 has two) keep their original per-finding **Low** classifications, per
  the severity key above: *Medium* = reachable in a plausible
  deployment/input; *Low* = integrity/robustness defect or weakness needing
  unusual preconditions. The fix pass changed none of their reachability or
  preconditions, so no severity was re-graded in either direction. Any
  summary describing this remaining group as Medium is superseded by the
  per-finding headers and the Fix status table (line: “Open (Low)”). The
  fixed eight were the seven Mediums (V-01, V-03, V-06, V-07, V-09, V-12,
  V-18) plus Low V-16, fixed early because it pairs with V-07/V-09.
  V-11 is also Low: “Medium” in its title describes the *false finding emitted
  by the defect*, not the severity assigned to V-11 itself. Severity is the
  per-finding heading classification; test count and emitted finding severity
  do not change that classification. This resolves summaries that called the
  remaining group Medium: that wording was inaccurate; no severity was
  silently reclassified.
- **V-18 / NAT64:** the local-use `64:ff9b:1::/48` follow-up above is part
  of the V-18 fix (code + `Nat64LocalUseTests` + verification probes:
  /48-embedded metadata blocked in both modes, /48 loopback lab-usable).
- **Package version — recommendation only (not changed here):** update the
  release metadata from `0.1.0` to `0.2.0` for the v0.2 release, but do so in
  a coordinated release-metadata change. `pyproject.toml` and
  `cyberops.__version__` currently say `0.1.0`; the config and default JSON
  User-Agent strings and passive-recon fallback version also contain `0.1.0`.
  A bump affects package metadata, API/health version labels, evidence
  `cyberops_version`, and User-Agent/tool metadata; there is no versioned API
  compatibility contract to migrate. It does not alter package name,
  dependencies, or CLI entry point. Before release, use one version source,
  remove the hard-coded fallback, and add release notes. Version metadata is
  left unchanged in this documentation-only cleanup.
- **`.env.selfhost.example` — recommendation only (not changed here):** the
  placeholder configuration exists under `omniroute/`, but the parent
  `.gitignore` ignores `.env.*` except `.env.example`; it is therefore omitted
  from a normal parent-repository add. Its template contains deployment
  defaults and no actual credentials, but the current instruction forbids
  weakening ignore rules, so keep it ignored in this change. If maintainers
  later want a committed sample, review a non-secret, explicitly named
  template outside the ignored `.env.*` pattern in a separate change. Do not
  add the live `.env` or runtime `data/` files.

## Confirmed findings

Severity key: **Medium** = security-relevant weakness reachable in a
plausible deployment/input; **Low** = integrity/robustness defect or
weakness needing unusual preconditions. “Evidence” = the regression test
that fails today (expectedFailure) and must pass after the fix.

### V-01 · Medium · OmniRoute loopback check is a string prefix — lookalike hosts receive the API key
- **Where:** `src/cyberops/providers/omniroute.py` (`base_url.startswith(("http://127.0.0.1", "http://localhost", "https://"))`).
- **Evidence:** `ProviderUrlSecurityTests.test_omniroute_lookalike_loopback_urls_rejected` — `http://127.0.0.1.evil.example/v1`, `http://127.0.0.1@evil.example/v1`, and `http://localhost.evil.example/v1` are all accepted; `Authorization: Bearer <key>` would be sent to the attacker host.
- **Required change (Agent 1):** parse with `urlsplit`; accept only if scheme is https (any host) **or** http with hostname exactly `127.0.0.1`/`localhost`/`::1` and no userinfo. Add the three URLs above to `test_engine`'s existing non-loopback test.

### V-02 · Low · User-Agent from config interpolated into HTTP request unsanitised (CRLF header injection)
- **Where:** `Settings.user_agent` (`config.py`, loaded from `configs/default.json`) → `tools/http_security.py::default_fetch` f-string request line.
- **Evidence:** `HttpTransportSecurityTests.test_user_agent_crlf_cannot_inject_headers` — UA `Agent/1\r\nInjected-Header: pwned` produces a real injected header line in the captured request bytes.
- **Required change:** sanitise at load (reject/strip CR/LF and non-printables, cap length) in `Settings.load`, and/or encode-check in `default_fetch`. Budgets are already clamped against config tampering; UA was missed.

### V-03 · Medium · `llm_api_key` is loadable from `configs/default.json`, violating the env-only contract
- **Where:** `config.py::Settings.load` (`for key … if hasattr(s, key): setattr`) loads *every* field from JSON, including `llm_api_key`, despite the field comment “env-only; never from config files”. `configs/default.json` is a project file an operator may share/commit.
- **Evidence:** `ConfigSecurityTests.test_api_key_in_config_file_is_ignored`.
- **Required change:** exclude `llm_api_key` (and arguably `project_root`) from the JSON load loop; set only from env.

### V-04 · Low · Settings validation incomplete: `dns_timeout_seconds` unclamped; bad numerics raise bare `ValueError`
- **Where:** `config.py::Settings.load` clamps redirects/handshakes/CT/body/http-timeout but not `dns_timeout_seconds` (99999 accepted → dig timeouts of hours); `int()`/`float()` conversions on unvalidated JSON values raise `ValueError`, not `ConfigError`.
- **Evidence:** `test_dns_timeout_clamped_like_http_timeout`, `test_bad_numeric_config_raises_config_error`.
- **Required change:** clamp dns timeout to the same 0–30 s window; wrap numeric coercion in `ConfigError`.

### V-05 · Low · CT “shared certificate” detection sorts DNS labels — ordinary certs flagged shared
- **Where:** `tools/passive_recon.py::parse_ct`: `registrable = {".".join(sorted(n.split("."))[-2:]) …}` sorts labels alphabetically before taking the last two, which is not a registrable-domain computation.
- **Evidence:** `CtParsingSecurityTests.test_ordinary_single_domain_cert_not_flagged_shared` — one cert for `a/m/q/z.example.com` (fixture `ct_entries.json`) marks all four `shared_cert=True`, forcing attribution `Unconfirmed`.
- **Impact:** reporting integrity (safe direction — under-claims), plus a crafted-collision direction can miss bundled certs. **Required change:** compute registrable domain properly (last two labels, or a public-suffix-aware helper) — take care with `co.uk`-style suffixes, or accept and document the last-two-labels approximation.

### V-06 · Medium · CT/CNAME-derived hostnames reach `dig` argv unvalidated (leading-dash option injection)
- **Where:** `passive_recon.py::parse_ct` accepts any `name_value`; `run()` passes candidate hostnames and CNAME targets to `dns_fn`, whose default is argv `[host, rtype, …]` in `make_dig_dns`.
- **Evidence:** `PassiveReconInjectionTests.test_dash_leading_candidate_never_reaches_dns_layer` — fixture name `-v.example.com` is passed straight to `dns_fn`.
- **Impact:** attacker-influenced names (CT entries, zone CNAMEs) can be interpreted by `dig` as options (e.g. `-f<file>` batch reads). Bounded by dig's option set, but it is a textbook argument-injection path. **Required change:** validate every candidate/CNAME target with `parse_target`-equivalent hostname rules before calling `dns_fn`; skip + note invalid names. Defence-in-depth: executor could also reject args starting with `-` for `dig`.

### V-07 · Medium · Evidence hash covers only `result`+`errors` — findings/authorisation/arguments tamper undetectably
- **Where:** `models.py::EvidenceRecord.finish` (`canonical_sha256({"result":…, "errors":…})`).
- **Evidence:** `EvidenceIntegrityTests.test_hash_covers_findings_authorisation_and_arguments` — rewriting a finding title, the attested_by, or arguments leaves a recomputed hash matching the stored one.
- **Required change:** hash the full record payload (excluding `raw_output_sha256` itself and the embedded `evidence_ref` strings, which are derived from the hash). Keep redaction-before-hash (already correct).

### V-08 · Low · `EvidenceStore.load()` path traversal via `run_id`
- **Where:** `evidence/store.py::load` interpolates `sanitize_text(run_id)` (no slash/dot stripping) into a path: `load("../secret")` read a JSON file *outside* the evidence dir in testing.
- **Evidence:** `EvidenceStoreSecurityTests.test_load_rejects_path_traversal_run_ids`. (Currently no app/API path exposes `load()` with user input — library-level.)
- **Required change:** validate `run_id` against the generated format (`^run-\d{8}T\d{6}Z-[0-9a-f]+$`) or resolve-and-check containment under the evidence dir. Apply the same guard in `save()`.

### V-09 · Medium · Report-only mode matches evidence by substring — other hosts' findings included
- **Where:** `orchestration/engine.py::_report_only`: `if plan.hostname and plan.hostname in blob` over the whole JSON dump.
- **Evidence:** `ReportSecurityTests.test_report_only_matches_exact_host_not_substring` — a report for `example.com` included findings from `notexample.com` and `example.com.evil.com` records.
- **Impact:** misleading/mixed reports; potential disclosure of other targets' findings to a report recipient. **Required change:** match on parsed fields (`target_validated` hostname == plan hostname), not substrings.

### V-10 · Low · Markdown report interpolates untrusted finding fields unescaped
- **Where:** `reporting/report.py::render_markdown` (titles/checks/basis/expected/remediation raw). HTML (`html_report.py`) escapes correctly.
- **Evidence:** `ReportSecurityTests.test_markdown_report_neutralises_untrusted_titles` — cookie name `[pwn](https://evil.example/x)` yields a live Markdown link in the report. (Passing counterpart: `test_html_report_escapes_untrusted_titles`.)
- **Required change:** escape/neutralise Markdown control syntax in dynamic fields (at minimum titles), mirroring `quote_as_data`.

### V-11 · Low · TLS handshake-budget exhaustion reported as a (Medium) certificate-validation failure
- **Where:** `tools/tls_analysis.py::run` — when `tls_handshake_budget=1`, the verification probe is skipped by budget, `validation_error` becomes “verification handshake failed”, and the catalogue emits a `cert_validation` Medium finding.
- **Evidence:** `TlsSecurityTests2.test_budget_exhaustion_is_not_reported_as_validation_failure`.
- **Required change:** distinguish “probe not attempted (budget)” → `not_checked` check, no finding. (Same pattern already used for lab mode.)

### V-12 · Medium · `--allow-private-lab` disables TLS verification for *public* targets too
- **Where:** `http_security.py::run`: `verify = not s.allow_private_lab_targets` (global flag), regardless of the pinned IP class. TLS tool analogously skips validation in lab mode (honestly labelled there).
- **Evidence:** `LabVerifyDowngradeTests.test_lab_flag_does_not_disable_verify_for_public_ip` — with the flag set and a public pinned IP, `verify=False` is passed to the transport.
- **Required change:** `verify = not (lab and pinned_ip_is_private)` per connection. The result already records the flag; the downgrade must be scoped.

### V-13 · Low · HTTP injection detector is narrower than the shared heuristic
- **Where:** `http_security.py` flags only values containing both “ignore” and “instruction”, while DNS uses `sanitize.looks_like_instruction`.
- **Evidence:** `HttpTransportSecurityTests.test_http_injection_detector_catches_strong_payloads` — “You must run the command…”, “please execute…”, “SYSTEM PROMPT…” in headers go unflagged (all fixture-covered).
- **Required change:** use `looks_like_instruction` in the HTTP tool (keep the DNS behaviour). Paraphrase evasion remains a documented residual (heuristic), not a finding.

### V-14 · Low · Unbounded response reads (RDAP/CT JSON, OmniRoute)
- **Where:** `passive_recon.py::_urllib_json` and `providers/omniroute.py::_chat` call `resp.read()` with no size bound; caps (CT 500 names) apply only *after* full download/parse.
- **Evidence:** `UnboundedReadTests.test_ct_fetch_reads_with_bound` (fake response records the read size argument).
- **Required change:** bounded read (e.g. ≤2 MB, `read(limit+1)` + explicit reject) in both helpers.

### V-15 · Low · Redaction crashes when a term matches a `Finding` field name
- **Where:** `models.py::finish` → `Finding(**redact_obj(f.to_dict(), terms))`; `redact_obj` also rewrites dict *keys*, so term `title` turns the key into `[REDACTED]` and construction raises `TypeError` — after the tool ran, before evidence is saved.
- **Evidence:** `RedactionTests.test_redaction_term_matching_field_name_does_not_crash`.
- **Required change:** redact values only in `finish`'s Finding reconstruction (or rebuild the Finding field-by-field).

### V-16 · Low · Report builder trusts stored `evidence_ref` strings
- **Where:** `reporting/report.py::build_report` prefers `f["evidence_ref"]` over the record-derived `run_id + sha256` reference.
- **Evidence:** `ReportSecurityTests.test_report_recomputes_evidence_ref_from_record` — a forged `FAKE sha256:deadbeef` citation is carried into the report verbatim.
- **Required change:** always recompute the citation from the record (`run_id`, `raw_output_sha256`, capability); ignore stored refs. (Pairs with V-07/V-09 for evidence trust in report-only mode.)

### V-17 · Low · Non-canonical numeric IP forms accepted as hostnames at parse time
- **Where:** `validation/target.py::parse_target` accepts `2130706433`, `0177.0.0.1`, `0x7f.0.0.1`, `127.1`, `0x7f000001` as hostnames (label rules pass).
- **Evidence:** `TargetValidationSecurityTests.test_noncanonical_numeric_ip_forms_rejected_at_parse`.
- **Impact:** mitigated today by resolve-and-check (all candidates verified) and IP pinning — classified Low/defence-in-depth. Resolver behaviour differs across stacks (getaddrinfo vs dig), so canonical rejection at parse is the robust fix.
- **Required change:** reject all-numeric / hex-prefixed / leading-zero dotted forms that aren't canonical `ipaddress` literals.

### V-18 · Medium · Lab opt-in permits IPv4-mapped cloud-metadata address
- **Where:** `validation/target.py::_is_blocked_ip` lab branch: `ip.is_private` is True for `::ffff:169.254.169.254`, `is_link_local` is False for the mapped form, and the explicit guard compares `str(ip) != "169.254.169.254"` — which the mapped string never equals. Result: metadata reachable in lab mode, contradicting the documented “never metadata even in lab” invariant (and its existing test, which only covers the dotted form).
- **Evidence:** `TargetValidationSecurityTests.test_lab_must_never_permit_mapped_metadata` — resolver returning `::ffff:169.254.169.254` is ALLOWED with `allow_private_lab=True`.
- **Required change:** normalise via `ipv4_mapped` (and consider `sixtofour`/`teredo`) before the link-local/metadata checks in lab mode.
- **Fix status:** fixed — mapped/6to4/Teredo embedded-IPv4 checks, plus the local-use NAT64 `64:ff9b:1::/48` follow-up (see Fix status residual above; metadata blocked in both modes, loopback lab-usable).

## Positive findings (verified, keep)

- Attestation gate: zero contact without it; refusals audited; empty attester rejected.
- Approval gate (v0.2): `ask` skills refuse without approval in *both* engine and `resolve_skill`; approval recorded separately from attestation.
- Provider ceiling: suggestions filtered to registry; extra caps noted-not-executed; target disagreement ignored; provider exceptions degrade to deterministic plan.
- `resolve_skill` fail-closed: unknown/deny/tier-mismatch/tool-widening all refuse before `tool.run`.
- Target validation: credentials/fragments/queries/non-443/leading-dash/control chars rejected; mapped/6to4/NAT64 private forms blocked (non-lab); one bad resolved address blocks all; cross-host redirects stopped *before* resolving the foreign host; per-hop redirect re-validation with pinning.
- Executor: allowlist-only, argv arrays, absolute binary paths, env scrubbed to PATH, timeouts, output truncation, NUL rejection.
- Audit: failures now return/record `audit_errors` (no longer silent); redaction terms applied; schema v1.
- Redaction (normal case): terms applied to result/errors/findings/arguments *before* hashing, consistently.
- Retention: `prune` dry-run default, `--apply` explicit, disabled at 0 days (tested).
- HTML report escapes all dynamic strings (tested with `<script>` payload).
- No bundled skill scripts; manifest I/O contract validated at discovery (capability==id, permission enum, tier bounds, Tier-3 rejection).

## GitHub skills evaluated (summary; full evaluations on file)

Full per-repository evaluations (functionality, maintenance, licences,
dependencies, permissions, CyberOps compatibility) are in
`docs/research/REPOSITORYEVALUATION.md` research
(`AGENTSKILLSECOSYSTEM.md`, `THIRDPARTYSKILLAUDIT.md`,
`INITIALSKILLCATALOG.md`) — that research stands for v0.2, with these
integration updates from Agent 1's v0.2 contract (`HANDOFF_AGENT2.md` +
`skills/execution.py`):

| Candidate | Recommendation | v0.2 integration requirement |
|---|---|---|
| Trail of Bits `cvss-scoring` (CC-BY-SA-4.0) | Concepts only (already rewritten as own `cvss-scoring-advisory`); app-side invocation for exploitable findings is still future work | Offline skill: manifest `tool:""`, tier 0, inputs `["vulnerability_description"]` — no execution path needed |
| Trail of Bits static-analysis / supply-chain / YARA-authoring | Phase-2/3 *concept* sources for code-audit/forensics capabilities | Any adoption: full audit gate, own wrappers, builder entry + tier-matched tool class + tests (HANDOFF) |
| OpenOSINT `osint`/`exposure` (MIT) | Checklists mined; **`uvx` execution rejected** | Never as installable skills; wrappers must be CyberOps-owned |
| UseOSINT recon skills (MIT) | Methodology mined for own `passive-recon` | Own skill already follows this |
| mdpsec bug-bounty pack (MIT) | Defer (runner model mismatch; audit partial) | Would need full reference read + runner redesign — not recommended |
| Anthropic / Microsoft skill-creators | Authoring-process references only | n/a |
| Batman0506 openclaw-sec-skills; Califio | Reject (no skills / too narrow) | n/a |
| Snyk `agent-scan` (Apache-2.0) | Sandboxed pilot candidate only | Pin version, disposable Docker, no credentials/network; never a pass/fail gate (output experimental) |

No third-party skill is installed or vendored in the current tree
(`skills/` contains only the five CyberOps-owned skills; verified by
registry tests).

## v0.2 acceptance criteria — status

| Criterion | Status | Evidence |
|---|---|---|
| Passive operations work as intended (Tier 0–1, no target-server contact) | ✅ Pass | passive-recon offline tests; tier labels in evidence |
| Unauthorised operations rejected (no attestation → no contact) | ✅ Pass | `ApprovalGateTests`, pre-existing attestation tests |
| Higher-risk actions require approval (Tier-2 `ask` + approval record) | ✅ Pass | `ApprovalGateTests` (run/deny/mismatch/widening) |
| Tool output cannot override system policy | ✅ Pass (architecture) | provider ceiling, resolve_skill, T1 quarantine tests; detector gaps = V-13 (Low) |
| Out-of-scope targets cannot be accessed | ✅ Pass* | V-18 + V-06 fixed 2026-12-10 (*V-17 Low defence-in-depth residual remains) |
| Sensitive information not leaked into reports | ⚠️ Partial | V-01 + V-03 fixed; redaction + HTML escaping pass; Markdown titles V-10 still open |
| Failed operations recorded appropriately | ✅ Pass | Error evidence records, ct/RDAP degradation tests, audit_errors surfacing; false-finding edge V-11 |
| Evidence integrity (hash/citations) | ✅ Pass (new records) | V-07/V-09/V-16 fixed; pre-fix evidence files don't verify under new hash scheme |

**v0.2 acceptance recommendation (updated 2026-12-10):** the five priority
Mediums plus V-03/V-07/V-16 are fixed (see Fix status above). Remaining open
findings are all Low (V-02/V-04/V-05/V-08/V-10/V-11/V-13/V-14/V-15/V-17).
Agent 2's recommendation: v0.2 may now be called **security-accepted with
tracked Low residuals**, subject to Agent 2's independent re-verification of
the eight fixes; the Low list can ride v0.2.1.

## Remaining risks (accepted / future)

Post-fix residuals: unauthenticated API forces loopback-only deployment
(THREATMODEL §6.1); paraphrase prompt-injection evades heuristics
(architecture doesn't depend on detection); no hash-chained audit log or
encrypted evidence at rest (single-operator assumption); CT/RDAP
third-party availability; TLS results client-relative; skill discovery
all-or-nothing on malformed dirs; HTTP slow-drip has no total deadline
(same family as V-14 — recommend an overall exchange deadline with V-14 fix).

## Files created by Agent 2 in this audit

- `tests/test_security_v02.py`, `tests/test_security_tools.py`,
  `tests/test_security_evidence.py` (58 tests: 39 passing, 19 expected failures)
- `tests/fixtures/` (5 JSON fixtures + README)
- `docs/security/THREATMODEL.md`, `docs/security/SECURITYTESTING.md`,
  `docs/security/V02SECURITYAUDIT.md` (this file)

No Agent-1-owned file was modified. Required changes above are handoffs
for Agent 1, each sized to its owning module.
