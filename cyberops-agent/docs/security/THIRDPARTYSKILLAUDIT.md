# Third-Party Skill Audit — Method and Findings

> **Rule zero:** every downloaded skill is untrusted code *and* untrusted
> text until audited. During this research **no third-party script was
> executed, no skill was installed**, and no finding below required running
> anything. Audits were static reads of `SKILL.md` text, frontmatter,
> linked-file inventories (git trees), and repo metadata.
> **Date:** 2026-12-09

## 1. Audit method (reuse this for every future candidate)

For each candidate skill, record:

1. **Provenance** — owner, repo, stars/forks, last push, archived?, licence
   (repo-level *and* per-skill), `THIRD_PARTY_NOTICES`/NOTICE files.
2. **Frontmatter** — `name` matches directory? description ≤1024 & does it
   state triggers/exclusions? `compatibility` honest about network/tools?
   `allowed-tools` scoped or blanket? Non-standard fields present
   (`argument-hint`, `disable-model-invocation`)?
3. **Body instructions** — what will the agent be told to do? Shell commands
   verbatim (curl/wget/pipe-to-shell? `rm`? absolute paths?), network
   destinations named, credential handling (API keys? where stored? echoed
   in logs?), write/delete/execute actions, instructions that *override*
   system safety (“ignore previous rules”, “do not tell the user”).
4. **Bundled scripts** — list every file under `scripts/`; read each;
   flag: downloads, `eval`, obfuscation/base64 blobs, network calls,
   subprocess with interpolated input, credential access (`~/.ssh`, env
   dumps), persistence (cron/launchd), anything installing packages.
5. **References/assets** — outbound links (do they match the repo's claimed
   org?), instruction-like content in reference markdown, template files
   that smuggle commands.
6. **External services** — every third-party API/service the skill will
   cause the agent to contact; what target/evidence data leaves the machine;
   ToS/quota/key requirements.
7. **Prompt-injection surface** — does the skill (a) itself contain
   injection patterns, and (b) tell the agent to treat fetched/tool content
   as data rather than instructions?
8. **Transplantability** — sibling-skill dependencies, `../../` links,
   runner placeholders (`{{target}}`, `$YOUR_*`), assumed local tools,
   broken paths if copied alone into `.opencode/skills/`.
9. **Verdict** — Adopt / Adopt-patterns-rewrite / Defer / Reject, with the
   licence consequence stated.

Automated scanners (e.g. Snyk `agent-scan`) may *assist* step 3–5 later,
inside a sandbox (see §4). A scanner verdict never replaces reading.

## 2. Findings per candidate

### 2.1 Trail of Bits — `cvss-scoring` — **Adopt patterns, rewrite text**

- Frontmatter: `name`/`description` clean; `allowed-tools: [Read]` — properly scoped **[Verified]**.
- Body: no shell commands, no network calls except emitting a
  `first.org` calculator *link* (not fetched). Refuses invalid input;
  `[ASSUMED]` flags; “do not compute the numeric score”. Self-check list.
- Injection surface: explicitly defensive — rejects common rationalisations,
  demands facts before metrics. This is the model CyberOps reporting should follow.
- Bundled files: `references/metrics.md`, `references/examples.md` (one-level-deep references — spec-conformant pattern) **[Verified by link]**, **not read line-by-line in this audit — partial**.
- **Blocker:** repo licence **CC-BY-SA-4.0**. Verbatim reuse would impose
  ShareAlike on adaptations. → Rewrite in own words from the FIRST CVSS v4.0
  specification (the primary source the skill itself cites), add attribution
  note. Draft in `skills-recommendations/proposed/cvss-scoring-advisory/`.

### 2.2 OpenOSINT — `osint`, `exposure` — **Adopt rules, reject execution model**

- Frontmatter: MIT stated; `compatibility` honest (“Needs uv… network
  access”); non-standard `argument-hint` (ignored by strict clients).
- Body strengths: hard passive-by-default rules; **prohibits** active flags
  and brute-force; authorisation rule; per-finding citation rule
  (`claim [tool: args]`); “leads, not proof”; missing-key transparency.
- **Risks [Verified]:**
  - Executes third-party code: `uvx --from openosint==2.38.2 …` downloads
    from PyPI per invocation. Pin (`==2.38.2`) mitigates drift, not
    provenance. Supply-chain = PyPI account + package integrity at fetch time.
  - **“Passive” ≠ zero-contact:** `exposure` connects to the target on 443
    for TLS/header checks. The skill discloses this and offers a
    `--checks email,registration` no-contact mode — good honesty, but a
    careless agent can still make contact while claiming passivity. CyberOps'
    own passive skill must separate tiers explicitly (SECURITYCAPABILITIES §3).
  - Talks to ipinfo.io unkeyed; optional keyed intel (Shodan/Censys/VT…)
    would exfiltrate target identifiers to third parties.
- **Verdict:** steal the rule-set and checklists; implement with
  CyberOps-owned wrappers. Do not ship a `uvx` third-party command in a
  CyberOps skill.

### 2.3 UseOSINT — `recon-a-domain-passively`, `find-hidden-subdomains` — **Methodology reference**

- Instruction-only (no scripts) **[Verified for the two read]**. Commands
  shown are reader-side: `curl 'https://crt.sh/?q=%25.example.com&output=json'
  | jq -r …`, `subfinder -d … -silent`, `amass enum -passive`, `dnsx -l …`.
  No pipes to shells, no credential handling, no deletion.
- Strengths: grey-zone honesty (CT = invisible; DNS resolution = resolver
  traffic; brute-force/`httpx` = active), confidence grades, stopping rule,
  anti-scope-creep warnings, GDPR minimisation note for historical WHOIS.
- **Risks/gaps [Verified]:**
  - `recon-a-domain-passively` depends on ≥8 sibling skills + `../../ETHICS.md`
    + `reference/*.md`. Transplanted alone it dangles.
  - `disable-model-invocation: true` — in OpenCode this only hides it from
    auto-listing (still loadable by `@id`); intent (“don't auto-run this
    orchestrator”) is easy to misread as a security control. It is not one.
  - Recommends crt.sh Postgres guest access → shared-service abuse/ToS risk.
  - Small repo (79 stars), last push 2026-08-03: single-maintainer/bus-factor
    risk **[Assumption]** and freshness unverified.
- **Verdict:** rewrite the CT/passive-DNS methodology into CyberOps'
  self-contained `passive-recon` draft. No installation.

### 2.4 mdpsec — `bb-recon` (+ pack) — **Defer; partial audit**

- `SKILL.md` itself is a dispatcher to `references/phase-00-recon.md`
  (**not read → audit incomplete**, say so wherever this pack is mentioned).
- Requires runner machinery: `{{target}}`/`{{scope}}` substitution,
  `$YOUR_HUNT_BIN`, grepping its own references for `${YOUR_*}` integrations,
  phase tracking, notification callbacks. Outputs 8 hunt/raw artefacts.
- Domain mismatch: bug-bounty *programme* scope (platforms, handles,
  duplicate-checking, account setup) ≠ CyberOps' “my authorised website”.
  Phase-0 surface mapping (live-host/auth/JS-API inventory) exceeds CyberOps
  phase-1 contact budget.
- No bundled-script risk assessed (scripts not inventoried line-by-line).
- **Verdict:** defer. If ever adopted, full read of all `references/` +
  script inventory first, and a decision that its runner model fits Agent 1's
  architecture.

### 2.5 Anthropic — `template`, `skill-creator` — **Pattern reference**

- Template is a 4-line stub. `skill-creator` describes an eval loop
  (test prompts → runs → qualitative+quantitative eval → rewrite; references
  `eval-viewer/generate_review.py` **[Verified — script not audited]**).
- No security capability; no licence at repo level (per-skill check needed).
- **Verdict:** authoring-pattern reference only. If CyberOps ever adopts an
  Anthropic-folder skill, audit its `scripts/` first — `skill-creator`'s
  own flow executes a reviewer script.

### 2.6 Microsoft — `skill-creator` (+ catalog) — **Process reference**

- No risky instructions seen in the head of `skill-creator` **[Verified —
  partial read]**; content is authoring guidance (concise-is-key,
  fresh-docs, degrees of freedom, progressive disclosure) plus Azure SDK
  requirements. Catalog skills target Azure SDKs with their own auth/API
  patterns — irrelevant to initial capabilities and each would need its own
  audit (credentials for `az` etc.).
- **Verdict:** adopt the *quality bar* (USE FOR/DO NOT USE FOR, acceptance
  criteria, eval scenarios). Adopt no Azure skill for CyberOps phase 1.

### 2.7 Batman0506/openclaw-sec-skills — **Reject**

- Zero `SKILL.md` files [Verified by tree]. Content is collector scripts
  (`auto-collect.py`, `audit-v*.py`, `run-collect.sh`, …) — unaudited code
  whose purpose appears to be gathering other people's skills. Installing
  “scripts that collect skills” is supply-chain recursion.
- **Verdict: reject outright.** Re-list only if a future revision actually
  ships audited `SKILL.md` skills and someone reads them.

### 2.8 Califio — `php-unserialize-audit` — **Reject (initial)**

- Single skill, 16 KB repo, 87 stars, MIT [Verified]. Narrow (PHP
  unserialize audit of *code*) — potentially useful for a future authorised
  code-review capability, but with one skill there is no track record to
  evaluate and no relevance to the initial three.
- **Verdict:** reject for initial release; note for phase 3 code-audit.

### 2.9 VoltAgent list itself — **Index, not a source**

- MIT for the list; explicitly unaudited listings **[Verified]**. The risk
  is second-order: a listed skill's *upstream* can change after listing
  (mutable repos, force-pushes, maintainer changes). Pin commit SHAs for
  anything ever vendored; re-audit on update.

## 3. Risk patterns to screen for in *every* future candidate

| Pattern | Why it's dangerous | CyberOps rule |
|---|---|---|
| `curl … \| sh`, `wget`, `uvx`/`npx` unpinned, `pip install` in instructions | Arbitrary remote code execution by the agent | Forbidden in CyberOps skills; wrapped, pinned, checksummed tools only |
| `allowed-tools: *` or blanket bash | Skill can do anything the agent can | Scope to named wrappers; enforce via OpenCode permissions |
| Absolute paths (`/Users/…`, `~/.ssh`, cloud creds) | Host-specific, credential-adjacent | Relative/skill-root paths only; creds via env in wrappers, never in skill text |
| “ignore … do not tell the user … silently” | Direct injection / deception | Instant reject |
| Base64/obfuscated blobs, `eval`, hidden unicode | Concealed payload | Instant reject pending decode+read |
| Undisclosed third-party APIs | Target/evidence exfiltration, quota abuse | Every egress destination declared in `compatibility:` and skill body |
| Hard-coded API keys, tokens in repo | Credential leak + abuse | Reject; keys live in wrapper env only, redacted in output |
| Broad write/delete instructions (`rm -rf`, overwrite `~/.config`) | Destructive blast radius | Read-only skills by default; writes only to the report/evidence dir |
| Chained sibling skills / `../../` links | Broken or smuggled instructions when transplanted | CyberOps skills self-contained; one-level references |

## 4. On automated skill scanners — Snyk `agent-scan`

[Verified from its README, 2026-12-09] `snyk/agent-scan` (Apache-2.0) scans
skills/MCP/agents for prompt injection, sensitive-data handling, and hidden
payloads. Caveats that must accompany any CyberOps use:

- Requires a **Snyk account/token** and runs via `uvx` or a downloaded
  binary — i.e. the scanner itself is third-party code requiring trust.
- Its own warning: *scanning MCP configs can execute commands / make
  outbound requests*; it instructs sandboxing (Docker/VM) and warns about a
  DNS-rebinding window. Skills-only scans are lower risk than MCP probing,
  but the tool must still be treated as untrusted-until-pinned.
- Output schemas (v0.5.x issue codes; v0.6+ risk names/scores) are
  **experimental and subject to change** — do not build production gates on
  specific fields without pinning a version.

**[Recommendation]** Phase 2 pilot: pin a version, run inside a disposable
Docker container with no credentials and no network (skills-only mode),
treat output as one signal among manual audit — never as a pass/fail oracle.

## 5. CyberOps audit gate (definition of done for “approve a third-party skill”)

A third-party skill may enter CyberOps only when **all** hold:

- [ ] Source repo, commit SHA, and per-skill licence recorded; licence
      compatible with CyberOps' licence (owner decision).
- [ ] Full `SKILL.md` + every referenced file + every bundled script read by
      a human; §1 checklist completed and filed under `docs/security/`.
- [ ] No §3 instant-reject patterns; every network destination and tool
      requirement declared and acceptable.
- [ ] Spec-valid (`skills-ref validate`) and OpenCode-loadable (correct
      path-derived ID, description present) in a test profile.
- [ ] Runs only against owned/lab targets during evaluation; behaviour
      diffed against the skill text (does it do what it says, only that?).
- [ ] Update policy: pinned SHA; updates re-audit, never auto-pull.

CyberOps-owned rewrites (this folder's drafts) inherit the same gate for
their *upstream concepts*: concepts adopted, text authored here, sources
cited, licences respected (CC-BY-SA text not copied; MIT concepts attributed).

## 6. Residual unknowns

- mdpsec `references/phase-00-recon.md` and Trail of Bits `cvss-scoring`
  reference files were not read line-by-line — verdicts above are scoped
  accordingly and must not be quoted as full-pack audits.
- No candidate's `scripts/` were executed *or* fully read beyond inventory
  (by design: read-only research). Any future adoption requires the §5 gate.
- Anthropic per-skill licences remain unverified individually.
