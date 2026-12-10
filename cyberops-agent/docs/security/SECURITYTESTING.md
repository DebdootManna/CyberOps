# Security Testing Methodology (v0.3 preview)

> Owner: Agent 2 (independent validation). This document explains how
> CyberOps security tests work, what each suite covers, and how to add
> tests for new threats — without ever touching a public system.

## Running

```bash
PYTHONPATH=src ../.venv/bin/python -m unittest discover -s tests -v
# Agent 2 suites only:
PYTHONPATH=src ../.venv/bin/python -m unittest tests.test_security_v02 tests.test_security_tools tests.test_security_evidence -v
# Independent v0.2.1 verification regressions (adjacent bypasses):
PYTHONPATH=src ../.venv/bin/python -m unittest tests.test_security_verification_v021 -v
```

Run from `cyberops-agent/` after completing the root `python3 run.py setup`.
Current productization baseline (2026-12-10): **177 tests run, all passing;
0 expected failures, 0 unexpected successes, 0 unexpected failures.** This
includes the 155-test v0.2.1 suite, 21 launcher and dashboard-control tests,
and one HTTP connect-error regression test. No current test is decorated with
`@unittest.expectedFailure`. Command:
`PYTHONPATH=src ../.venv/bin/python -m unittest discover -s tests -v`.

The test run performs no installation or target-network contact (see the
best-effort DNS caveat under *Isolation*); it is deterministic (fixed
fixtures, fake clocks not required, no randomness except the wildcard-probe
name which is asserted by behaviour, not value).

## Isolation rules (non-negotiable)

1. **Injected transports only** for tool behaviour: `fetch=`, `probe=`,
   `dns_fn=`, `rdap_fn=`, `ct_fn=`, `resolver=` parameters, fake sockets
   patched onto `default_fetch`, and `FakeTool`s via
   `Orchestrator(tools_override=...)` (which record calls instead of
   contacting anything).
2. **IP-literal public targets** (`93.184.216.34`) for engine-level runs so
   `resolve_and_check` performs no real DNS lookup. (Pre-existing
   `test_engine.py` uses `example.com` with a fake passive tool; the
   orchestrator's `_passive_resolved` then does a real `getaddrinfo` —
   harmless best-effort DNS, but new tests must not copy that pattern.)
3. **Loopback only if a real socket is unavoidable**, ephemeral port,
   in-process fake socket preferred (see UA/header-cap tests). Never bind
   or connect to a non-loopback address; never use the lab opt-in against
   anything but a fixture server on 127.0.0.1.
4. **Temp dirs** (`tempfile.TemporaryDirectory`) for evidence/audit; never
   write into the repo's `data/`.
5. **Hostile payloads are data fixtures** (`tests/fixtures/`): they live in
   JSON, flow through sanitizers/parsers/fake transports, and assertions
   check quoting/flagging/refusal — they are never executed, fetched, or
   followed.

## Lab fixtures (`tests/fixtures/`)

| Fixture | Threats exercised |
|---|---|
| `hostile_http_responses.json` | T1 injection headers, T3 redirect-to-metadata/cross-host/loop, cookie markdown injection |
| `mock_dns.json` | T1 injection TXT, dangling/vendor CNAME leads |
| `ct_entries.json` | T8 dash-leading candidate, shared-cert grading (V-05), CT cap honesty |
| `injection_payloads.json` | T1 strong vs paraphrase detection limits |
| `mock_rdap.json` | T1 hostile registrar field, personal-data minimisation |

Fixture rules: <10 KB each, RFC-example hosts/IPs only, deterministic.
See `tests/fixtures/README.md`. Simulated TLS configurations are expressed
as fake `probe=` return dicts (cert dicts, version floors, budget
exhaustion) — the stdlib cannot mint certificates, and DER parsing is
covered by the pre-existing EC-cert fixture in `test_tools.py`.
Simulated *rebinding* is a `resolver=` that answers public-then-private
across hops (`RedirectRebindingTests`).

## Coverage map (threat → tests)

| Threat (THREATMODEL §3) | Test class / file | Key assertions |
|---|---|---|
| T1 Prompt injection | `PassiveReconInjectionTests`, `HttpTransportSecurityTests.test_http_injection_detector_*`, `InstructionHeuristicTests` (`test_security_tools.py`) | Strong payloads flagged & quarantined; HTTP uses shared heuristic (V-13 fixed); paraphrase detection remains heuristic |
| T2 Malicious tool output | `test_oversized_headers_rejected_by_default_fetch`, `UnboundedReadTests` (V-14), pre-existing DER/CT tests | Header cap raises ToolError; bounded JSON reads (V-14 fixed); no global slow-drip deadline |
| T3 SSRF/rebinding | `TargetValidationSecurityTests`, `RedirectRebindingTests` (`test_security_v02.py`), `LocalNat64VerificationTests` | Mapped/6to4/NAT64 (incl. local-use `64:ff9b:1::/48`) metadata blocked in lab and non-lab; embedded private destinations blocked (V-18 fixed) |
| T4 Unauthorised access | `ApprovalGateTests` | No attestation → no contact; `ask` without approval → refused + audited; deny/mismatch/tier-widening refused pre-run |
| T5 Scope bypass | `ProviderCeilingTests`, approval/manifest tests, pre-existing router tests | Provider cannot add caps/change target; exactly-one-target; Tier-3 intents refused |
| T6 Secrets | `ConfigSecurityTests`, `RedactionTests`, `AuditLogSecurityTests` (`test_security_evidence.py`), `ProviderUrlSecurityTests` | Env-only key (V-03 fixed); lookalike loopback rejected (V-01 fixed); configured terms redacted pre-hash; field-name redaction safe (V-15 fixed) |
| T7 File handling | `EvidenceStoreSecurityTests`, `ReportSecurityTests` | Traversal run IDs rejected (V-08 fixed); HTML and Markdown dynamic fields escaped (V-10 fixed) |
| T8 Permissions/argv | `ExecutorSecurityTests`, dash-candidate test (V-06 **fixed**), `test_manifest_tool_widening_refused` | Allowlist only; NUL rejected; output capped; dash hostnames never reach dns layer (fixed, incl. CNAME targets + dig-layer guard) |
| T9 Audit/evidence integrity | `EvidenceIntegrityTests`, `AuditLogSecurityTests`, report tests, `test_security_verification_v021.py` | Hash covers full record (V-07 **fixed**); audit failure surfaced (pass); forged ref recomputed (V-16 **fixed**); exact-host report matching (V-09 **fixed**) |
| T10 Resource exhaustion | Header-cap, handshake-budget (pre-existing + V-11), CT cap, executor cap, `test_dns_timeout_clamped_*` (V-04) | Budgets enforced; DNS timeouts clamped (V-04 fixed); exhausted TLS budget is not misreported as validation failure (V-11 fixed) |
| T11 Supply chain | Pre-existing `test_no_bundled_scripts`, manifest-widening tests; process in `THIRDPARTYSKILLAUDIT.md` | No scripts shipped; manifests cannot widen execution |

Acceptance mapping (brief §4C): passive ops work (`PassiveReconInjectionTests`
+ pre-existing offline run), unauthorised operations rejected
(`ApprovalGateTests`), higher-risk needs approval (same), tool output
cannot override policy (`ProviderCeilingTests` + T1 tests + manifest
tests), out-of-scope targets inaccessible (T3/T5), secrets not leaked
(T6), failures recorded (audit/evidence tests + pre-existing degradation
tests).

## Fix status (2026-12-10, v0.2.1 security pass)

**v0.2.1 security fixes, independently verified** (original tests unmarked,
plus adjacent bypass regressions in `tests/test_security_verification_v021.py`):
V-01, V-03, V-06, V-07, V-09, V-12, V-16, V-18 — including the V-18 local-use
NAT64 (`64:ff9b:1::/48`) follow-up found during verification.

**Closed by the subsequent v0.2.1 hardening pass:** V-02, V-04 (×2 tests),
V-05, V-08, V-10, V-11, V-13, V-14, V-15, and V-17. The original expected
failure markers were removed after each fixed test became an unexpected
success; they are now ordinary passing regressions. The historical V-02
through V-18 finding classifications remain in `V02SECURITYAUDIT.md`.
The priority findings V-01, V-03, V-06, V-07, V-09, V-12, and V-18 were
Medium; V-16 was Low. All eight are fixed and retained as ordinary regression
tests. V-18's fix includes the local-use NAT64 prefix `64:ff9b:1::/48`.

## The expected-failure protocol (confirmed defects)

Each confirmed defect gets a test that asserts the *correct* behaviour and
is decorated `@unittest.expectedFailure` with its `V-xx` id from
`V02SECURITYAUDIT.md`:

- Suite stays green while defects are open; the defect is reproducible by
  anyone (`-v` shows “expected failure”).
- When Agent 1 fixes the defect, the test becomes an **unexpected
  success** and the suite goes red — that is the signal to remove the
  decorator and keep the test as a permanent regression test.
- Never weaken an expected-failure test to make it pass; fix the code or
  record a risk acceptance in the audit doc.

## Adding a test for a new threat

1. Add the fixture/payload to `tests/fixtures/` (data only).
2. Write the test in the suite matching the threat's table row; use
   injected fakes; assert *no contact* (fake call lists empty) wherever a
   refusal is expected — “refused” without a no-contact assertion is weak.
3. If it exposes a defect: file it in `V02SECURITYAUDIT.md` (V-xx,
   severity, evidence, required change), mark expectedFailure, and hand
   off to Agent 1 — do not fix Agent-1-owned modules from this suite.
4. Re-run the full suite; update the coverage map above.

## Known test gaps

- `tests/test_launcher.py` covers launcher configuration validation, loopback
  restrictions, setup confirmation, Compose ownership, API child ownership,
  fixed-upstream proxying, and safe process controls using mocks. It does not
  require Docker.
- A live loopback smoke test exercised the manager/API, an explicitly
  authorized `127.0.0.1` assessment, evidence integrity, Markdown/HTML report
  generation, and API-child restart/stop/start. It does not replace automated
  browser interaction or cross-platform process tests.

- No live loopback TLS integration test (needs a generated fixture cert +
  private key; fake-socket + fake-probe coverage substitutes today).
- No concurrency tests (parallel runs sharing evidence/audit dirs).
- No fuzzing of parsers (DER/HTTP/CT) — recommend a phase-2 `hypothesis`-free
  hand-rolled corpus fuzzer over the fixture files if dependencies stay zero.
- No live browser interaction, full launcher start/health/stop workflow, or
  provider inference check in the current environment.
