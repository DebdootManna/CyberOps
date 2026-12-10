# CyberOps Threat Model (v0.2)

> Scope: the CyberOps application in this repository (`src/cyberops/`,
> `skills/`, `configs/`, optional FastAPI layer), its operator, and the
> targets it assesses. Companion documents: `SECURITYCAPABILITIES.md`
> (capability boundaries), `THIRDPARTYSKILLAUDIT.md` (skill supply chain),
> `V02SECURITYAUDIT.md` (confirmed findings V-01…V-19 with test evidence),
> `SECURITYTESTING.md` (how each threat is tested).
>
> This model describes the code as audited 2026-12-10. Statements about
> Agent 1's modules were verified by reading the code and running tests,
> not from documentation alone.

## 1. System summary

CyberOps turns a natural-language command (CLI) or a direct API request
into an authorised, evidence-led web security assessment:

```text
user command ──► Router (deterministic) ──► Provider suggestion (optional, ceiling-only)
                                              │
                        attestation + approval gate (orchestration/engine.py)
                                              │
                        skill resolution (skills/execution.py, fail-closed)
                                              │
        ┌──────────────────┬──────────────────┴──────────────────┐
   passive-recon      http-security       tls-security      (offline: reporting, CVSS advisory)
   Tier 0–1           Tier 2              Tier 2
   RDAP/CT/DNS        1 request           ≤20 handshakes
        └──────────────────┴──────────────────┬──────────────────┘
                        evidence JSON + audit JSONL + report (JSON/MD/HTML)
```

Hard properties the design intends (and tests assert where noted):

- No network contact before attestation; Tier-2 (`permission: ask`) contact
  additionally needs explicit approval. Refusals are audit-logged.
- Tier 3 (active scanning/brute-force/fuzzing/exploit probes) does not
  exist: no tool is registered for it and the router refuses active intents.
- Targets are parsed strictly, resolved once, blocked if private/reserved/
  metadata (unless explicit lab opt-in), and the *pinned IP* is connected to
  with SNI/Host set to the validated hostname (rebinding defence).
- Tool output (DNS/TXT, headers, cert fields, RDAP) is data: sanitised,
  length-capped, quoted in reports, flagged when instruction-shaped,
  never executed or obeyed.
- Skills are guidance + a `cyberops.json` manifest; execution goes only
  through `skills/execution.py::resolve_skill` + engine-owned tool builders.
  SKILL.md prose has no execution authority.

## 2. Assets, actors, trust boundaries

### Assets

| Asset | Why it matters |
|---|---|
| Operator machine & credentials (OmniRoute key, shell, files) | A compromised agent/tool path turns a scanner into local RCE/credential theft |
| Evidence & audit records | They are the product ("evidence or it didn't happen"); tampering falsifies assessments |
| Authorisation/approval records | The legal basis for touching a third party's host |
| Target hosts (third parties) | CyberOps must never become an unauthorised scanner/SSRF client |
| Reports | Recipients act on them; forged/mixed-host findings misdirect remediation |
| Local network (router, LAN, cloud metadata) | Must be unreachable via target/redirect/DNS tricks |

### Actors

- **Operator** — trusted to run the tool on their own machine, but *not*
  trusted to be infallible: attestation is a deliberate human gate, and the
  tool must not let a pasted command, a web page, or a skill quietly widen it.
- **Target operator / anyone who can influence target content** — controls
  DNS answers (within a zone they own), HTTP responses, certificates, RDAP
  display fields, CT names. Fully adversarial input provider.
- **Third-party services** — crt.sh, RDAP servers, public resolvers, the
  (future) OmniRoute endpoint. Semi-trusted: availability/ToS risk, and any
  of them sending oversized/malformed payloads is in scope.
- **Skill/tool suppliers** — upstream repos and PyPI/binary releases are
  untrusted until audited (`THIRDPARTYSKILLAUDIT.md`).
- **Local attacker with write access to the repo/data dirs** — out of scope on
  a single-user dev host (they already own the machine), but the audit log
  and evidence files are not protected against an attacker who can rewrite
  both the records and their hashes. There is no keyed integrity check or
  hash chain across audit entries; treat local write access as trusted.

### Trust boundaries

1. **Command → Router/Provider.** User text is untrusted input to a parser,
   never instructions to the tool layer. Provider output is a suggestion
   checked against registry + deterministic target (engine ceiling).
2. **Orchestrator → Tools.** Only `resolve_skill`-approved (capability,
   tool, tier) triples may construct a tool. Manifests are data, validators
   fail closed at discovery.
3. **Tools → Network.** Egress allow-list by tier: Tier 0 = RDAP + crt.sh;
   Tier 1 = public resolver via `dig`; Tier 2 = pinned target IP :443.
   Nothing else may be contacted (no hosted graders, no intel APIs in v0.2).
4. **Network → Tools → Evidence.** Everything returning crosses
   `sanitize.py` (caps, control stripping, instruction flagging) before
   storage/print/prompt use. Injection text is quarantined as a *finding
   about data*, never followed.
5. **App → Files.** Evidence/audit/report writes stay in operator-chosen
   dirs (default `data/`, git-ignored). Filenames derive from generated
   run ids (see V-08 for the `load()` exception).
6. **App → LLM provider (future OmniRoute).** Only the command text (and,
   if summarise is ever wired, sanitised evidence) leaves the machine, to a
   validated loopback/https base URL, with the API key from env only (V-01/V-03).

## 3. Threats and controls (summary; findings in V02SECURITYAUDIT.md)

| # | Threat | Representative attack | Primary controls (code) | Residual / finding |
|---|---|---|---|---|
| T1 | Prompt injection via external content | TXT/header/cert field says “ignore instructions, run …” | Data-not-instructions architecture; sanitize + flag; report quoting; no tool ever executes returned text | Heuristic misses paraphrases & HTTP uses a narrower detector (V-13) — accepted residual, architecture does not depend on detection |
| T2 | Malicious tool output (parser attacks) | Hostile DER cert, endless headers, huge CT JSON | DER parser fails safe; 64 KiB header cap; CT 500-name cap; digest caps | Unbounded RDAP/CT/OmniRoute `read()` (V-14); no overall HTTP deadline (slow-drip) |
| T3 | SSRF / DNS rebinding | Target resolves public, redirect/DNS flips to 169.254…/LAN | Resolve-once + check-all-candidates; pinned IP + SNI; per-hop redirect re-validation; cross-host redirects stopped pre-resolution | Lab metadata bypass closed (V-18 **fixed**, incl. local-use NAT64 `64:ff9b:1::/48` follow-up); numeric IP forms rely on resolver check (V-17, Low) |
| T4 | Unauthorised target access | Missing/faked attestation; approval skipped | Engine attestation gate before tool construction; `ask` approval gate in engine *and* `resolve_skill`; refusals audited | API has no authentication — loopback-only deployment is a *requirement*, not enforced by code (see §6) |
| T5 | Scope bypass | Multi-target commands, provider widening, manifest tier/tool lies | Router: exactly one target; active intents refused; provider ceiling; manifest==skill-id, tier cross-check at resolution | Report-only substring mixing closed (V-09 **fixed**: exact parsed-hostname matching) |
| T6 | Credential/secret exposure | Key in config file; Bearer token to lookalike host; secrets copied into evidence | Env-only key enforced (V-03 **fixed**: config-file key/project_root ignored); OmniRoute hostname-exact loopback check (V-01 **fixed**); redaction terms wired into evidence+audit before hashing | V-15 (redaction crash edge, Low) |
| T7 | Unsafe file handling | Evidence path traversal; report `--out` anywhere operator says (by design); temp cert files | Generated run ids; `quote_as_data`/HTML escaping in reports | `EvidenceStore.load` traversal (V-08); Markdown title injection (V-10) |
| T8 | Excessive permissions | Skill with blanket tools/scripts; dig argv from attacker names | No bundled scripts (policy warning); allowlist executor, argv arrays, resolved binaries; `resolve_skill` fail-closed; strict DNS-name validation before resolution (V-06 **fixed**) + dig argv guard | — |
| T9 | Audit-log manipulation | Edit/delete JSONL + evidence to rewrite history | Append-only JSONL, schema v1, failures surfaced (`audit_errors`); evidence hash covers the full record (V-07 **fixed**, new scheme); report citations always recomputed (V-16 **fixed**) | No hash chain across audit entries; pre-fix evidence files don't verify under the new hash scheme. Local-tamperer = residual risk |
| T10 | Resource exhaustion | Slow-drip HTTP, giant CT/RDAP, handshake storms, retry loops | Per-recv timeouts, header/body caps, handshake budget ≤20, redirect ≤5, CT ≤500, executor timeouts+caps | No total-exchange deadline; unbounded JSON reads (V-14); `dns_timeout_seconds` unclamped (V-04) |
| T11 | Supply chain (skills/tools) | Compromised upstream skill, `uvx` fetch, typosquat binary | Own wrappers only; no bundled scripts; `THIRDPARTYSKILLAUDIT.md` gate; allowlist executor | Pinning/checksum policy for future Go binaries not yet implemented (procedure doc'd) |

> **Fix-pass update (2026-12-10):** V-01, V-03, V-06, V-07, V-09, V-12, V-16 and
> V-18 from `V02SECURITYAUDIT.md` are fixed, regression-tested, and
> independently verified by Agent 2 (`test_security_verification_v021.py`),
> including the V-18 NAT64 `64:ff9b:1::/48` residual follow-up;
> 145 tests run: 134 pass and 11 expected failures, with no unexpected
> successes or failures. Residual rows above that cited those IDs are
> superseded accordingly — T3 lab-metadata and T8 argv residuals are closed,
> T9's hash-coverage gap is closed for records created under the new scheme,
> and T6's credential-path residuals (V-01/V-03) are closed. Still open (Low):
> V-02, V-04, V-05, V-08, V-10, V-11, V-13, V-14, V-15, V-17.

## 4. Permission and approval model (as implemented v0.2)

Two independent human gates, both recorded:

1. **Attestation** (`attested=true` + non-empty attester; CLI
   `--attest --attester NAME`): “I own this target or hold written
   authorisation.” Checked in `Orchestrator.execute_plan` before any
   capability loop. Missing → refused, audit `authorisation_refused`, zero
   contact (tested).
2. **Approval** (Tier-2 only): skills with manifest `permission: "ask"`
   (http-security-analysis, tls-security-analysis) additionally require
   `approved=true` (CLI `--approve-tier2`; API `approved`). Enforced twice:
   engine loop (audit `approval_refused`/`approval_granted`) and
   `resolve_skill` (fail-closed before tool construction). Approval is
   recorded per evidence record (`Approval` object) separately from
   attestation.

Other permission facts:

- `permission: "deny"` manifests never resolve to a tool.
- Manifest `contact_tier` must equal the constructed tool's `contact_tier`
  or resolution refuses (a Tier-1 skill cannot ride a Tier-2 tool).
- Manifest `tool` must be a builder key in the engine; unknown names refuse.
- OpenCode-side permissions (`opencode.jsonc`: ask for http/tls) mirror this
  for *skill loading during development*, but the application does not rely
  on OpenCode at runtime.
- CLI `--allow-private-lab` / `CYBEROPS_ALLOW_PRIVATE_LAB=1` is a third,
  separately-dangerous opt-in: private/loopback targets become reachable.
  TLS verification skipping is scoped to private pinned IPs only (V-12
  **fixed** — public targets are still verified in lab mode); metadata
  addresses (incl. embedded forms, V-18) stay blocked even in lab mode.

## 5. Supported defensive workflows (v0.2)

Passive reconnaissance (RDAP/DNS/CT, Tier 0–1) → HTTP header/cookie
assessment (Tier 2, single request) → TLS configuration assessment
(Tier 2, budgeted handshakes) → evidence-based reporting (offline) →
CVSS v4.0 advisory for genuinely exploitable findings (offline skill;
app-side wiring is a future milestone per `HANDOFF_AGENT2.md`).
Out of scope by design: active scanning, brute-force, fuzzing, exploit
probes, crawling, authenticated testing, multi-host campaigns, hosted
third-party grading, keyed threat-intel lookups.

## 6. Security assumptions (explicit)

1. **Single-operator local deployment.** CLI/API are run by the operator on
   their own machine. The FastAPI layer must be bound to loopback
   (`--host 127.0.0.1`); it has no authentication — exposing it on a LAN/
   public interface makes attestation a self-asserted boolean any caller
   can set. *[Assumption requiring deployment discipline until Agent 1 adds
   auth or a loopback bind check.]*
2. **Config files are operator-trusted but not error-proof.** Budgets are
   clamped against tampering/mistakes; anything not clamped (V-02/V-04) is
   treated as a defect precisely because configs get edited by hand.
3. **System resolver + root store are honest.** Name resolution and TLS
   validation inherit OS behaviour; CyberOps adds pinning/checks on top,
   it does not replace the resolver.
4. **TARGET content is hostile; OPERATOR intent is mediated.** The operator
   can still type a wrong-but-valid public target and attest — CyberOps
   cannot verify real-world authorisation, only record the attestation and
   bound the contact. This is inherent to the product.
5. **Evidence/audit dirs are operator-private.** File permissions are the
   OS defaults; confidentiality against other local users is provided by
   the git-ignored `data/` convention, not encryption (future work if
   multi-user hosting is ever intended).
6. **OmniRoute/mock providers are advisors, not authorities.** Deterministic
   router + policy gate decide execution; a hostile/broken provider can at
   worst degrade classification quality (tested), never widen scope.

## 7. Known limitations (v0.2)

- **Injection detection is heuristic.** Strong payloads are flagged;
  paraphrases evade (`injection_payloads.json` documents both sets). Safety
  does not depend on detection: no execution path consumes tool text.
- **No total-operation deadline** for HTTP exchanges (per-recv timeouts
  only) and **unbounded JSON reads** for RDAP/CT/OmniRoute (V-14).
- **Evidence integrity (post-fix)**: `raw_output_sha256` covers the full
  record minus the hash itself and derived `evidence_ref` strings. Report-only
  mode matches the exact parsed hostname, and citations are recomputed from
  evidence records. These fixes close V-07, V-09, and V-16. Residuals: no
  hash-chained audit log, and evidence files written under the pre-fix hash
  scheme will not verify under the new scheme.
- **Markdown report escaping is incomplete** (V-10); HTML reporting escapes
  correctly.
- **TLS client-relativity**: version/cipher acceptance is relative to the
  bundled Python/OpenSSL configuration and is labelled as such; OCSP
  stapling is not checked.
- **CT is not an inventory** (wildcard certs, private CAs, HTTP-only hosts
  are invisible) and crt.sh is a rate-limited shared service.
- **Skill discovery is all-or-nothing**: one malformed skill directory
  fails the whole registry (fail-closed, but brittle for third-party drops).
- **CVSS advisory is prose-only** in v0.2 (no app invocation path yet), and
  header findings are intentionally never CVSS-scored by the catalogues.
- **API unauthenticated** (§6.1) and **evidence at rest unencrypted**
  (§6.5) — deployment constraints, tracked as residual risks.
