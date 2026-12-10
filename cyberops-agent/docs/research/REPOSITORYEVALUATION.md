# Repository Evaluation — Agent Skills Sources

> **Status:** Research only. Repositories were *read* via GitHub pages, the
> GitHub API, and raw `SKILL.md` fetches on 2026-12-09. Nothing was cloned
> into the project, installed, or executed.
> **Label convention:** [Verified] = fetched/read directly ·
> [Assumption] = not verified · [Recommendation] = judgement for CyberOps.

## Evaluation method

For each repository we checked: existence and description; star/fork counts
and last push (GitHub API, 2026-12-09); detected licence (plus licence file
head where it matters); `SKILL.md` inventory (git tree); and — for the
shortlisted security skills — the full `SKILL.md` text. “Maintenance” below
means *pushed recently*, not *good*; no code was run.

## Summary table

| Repository | Stars | Pushed | Licence | `SKILL.md` count | Verdict for CyberOps |
|---|---:|---|---|---:|---|
| `agentskills/agentskills` | 28,022 | 2026-11-04 | Apache-2.0 (code), CC-BY-4.0 (docs) | — (spec/docs) | **Adopt as format authority** |
| `anthropics/skills` | 206,223 | 2026-12-04 | None detected at repo level; README: many skills Apache-2.0 | 20 (19 + template) | **Pattern reference only** |
| `VoltAgent/awesome-agent-skills` | 37,948 | 2026-12-07 | MIT (list only) | — (index) | **Discovery index; never install from listing alone** |
| `microsoft/skills` | 3,326 | 2026-12-09 | MIT | 216 by tree count | **Process reference only** (Azure-skewed) |
| `trailofbits/skills` | 8,731 | 2026-12-02 | **CC-BY-SA-4.0** | 99 | **Best security source; rewrite concepts, phase 2+** |
| `OpenOSINT/OpenOSINT` | 2,074 | 2026-12-07 | MIT | 2 | **Checklists/citation rules: adopt. `uvx` execution: reject for prod** |
| `UseOSINT/Skills` | 79 | 2026-08-03 | MIT | 29 | **Methodology reference; rewrite into own single skill** |
| `mdpsec/bug-bounty-hunting-prompts` | 1,035 | 2026-12-07 | MIT | 13 | **Defer** (bug-bounty runner model) |
| `Batman0506/openclaw-sec-skills` | 350 | 2026-06-25 | MIT | **0** | **Reject** (no skills; collector scripts) |
| `califio/skills` | 87 | 2026-04-30 | MIT | 1 | **Reject for initial release** (single narrow skill) |
| `snyk/agent-scan` | 3,311 | 2026-12-09 | Apache-2.0 | — (scanner) | **Sandboxed pilot candidate later; not a skill source** |

## 1. `agentskills/agentskills` — the specification

- [Verified] “Specification and documentation for Agent Skills”; site
  <https://agentskills.io>; 147 commits; Apache-2.0 code / CC-BY-4.0 docs.
- [Verified] Provides the spec (§2–3 of `AGENTSKILLSECOSYSTEM.md`) and the
  `skills-ref` validator library.
- **[Recommendation] Adopt.** This is the compatibility target. Every
  CyberOps-owned skill should pass `skills-ref validate` and follow the
  spec's naming/description limits even though OpenCode is lenient.
- Link: <https://github.com/agentskills/agentskills>

## 2. `anthropics/skills` — Anthropic examples

- [Verified] 206,223 stars, 24,144 forks. README disclaimer: *“These skills
  are provided for demonstration and educational purposes only… Always test
  skills thoroughly in your own environment before relying on them for
  critical tasks.”*
- [Verified] Inventory (git tree): `docx, pdf, pptx, xlsx, doc-coauthoring,
  algorithmic-art, canvas-design, frontend-design, slack-gif-creator,
  theme-factory, web-artifacts-builder, mcp-builder, webapp-testing,
  brand-guidelines, internal-comms, skill-creator, claude-api,
  academy-guide, discernment-nudge` + `template/SKILL.md` (a 4-line stub:
  `name: template-skill`, body “Insert instructions below”).
- [Verified] **No reconnaissance, HTTP-header, or TLS skill exists here.**
  `webapp-testing` (Playwright against *local* web apps) and `mcp-builder`
  are the nearest neighbours.
- [Verified] Licence risk is real: GitHub detects **no repo-level licence**;
  the README asserts many skills are Apache-2.0. Per-skill licence must be
  confirmed before copying any text.
- **[Recommendation]** Use `template/` + `skill-creator` as authoring
  patterns (frontmatter-only-two-required-fields; eval loop with test
  prompts). Do not install any Anthropic skill into CyberOps for security
  functionality — there isn't one. `webapp-testing` is a possible phase-2
  *lab-only* reference.
- Link: <https://github.com/anthropics/skills>

## 3. `VoltAgent/awesome-agent-skills` — curated index

- [Verified] 37,948 stars, MIT licence **for the list**. Claims 1,000+
  skills (badge counter 1,497+); table of OpenCode paths
  (`.opencode/skills/` project, `~/.config/opencode/skills/` global) —
  consistent with OpenCode docs.
- [Verified] Its own security notice: *“Skills in this list are curated,
  not audited… review potential security risks and validate the source
  yourself”*, recommending Snyk `agent-scan` and an agent-trust hub.
  Licence footer repeats: maintainers “do not audit, endorse, or guarantee
  the security or correctness of listed projects”.
- [Verified] Its “Security Skills by Trail of Bits Team” section lists ~21
  entries while the Trail of Bits repo actually contains 99 `SKILL.md`
  files — the index is a lagging subset, and at least one listed name
  (`insecure-defaults`) did not appear in the current repo tree (possibly
  renamed to `sharp-edges` — **[Assumption]**, not confirmed).
- **[Recommendation]** Use as a *discovery* index only, with the same
  suspicion as any awesome-list. Every candidate still needs the full audit
  in `THIRDPARTYSKILLAUDIT.md`. Never bulk-install.
- Link: <https://github.com/VoltAgent/awesome-agent-skills>

## 4. `microsoft/skills` — Microsoft Azure/Foundry skills

- [Verified] 3,326 stars, MIT, very active (840 commits; pushed
  2026-12-09). Contains an `.opencode/` directory, i.e. OpenCode is a
  first-class target. README advertises 174/175 skills; the git tree
  contains **216** `SKILL.md` files — the discrepancy is counting method
  (plugins vs symlinked `.github/skills` mirrors) and is noted here because
  “skill count” marketing in this ecosystem is unreliable generally.
- [Verified] Content is overwhelmingly Azure SDKs/Foundry per language
  (Python 39, .NET 28–29, TypeScript 25, Java 25–26, Rust 7, Core 11,
  Foundry 11 in the README's own breakdown). No passive-recon, HTTP-header,
  or TLS-analysis skill was found in the catalog. Nearest: `azure-compliance`,
  `cloud-solution-architect`, `debugview` (Windows-only) — none applicable
  to the initial three capabilities.
- [Verified] Quality process is the valuable part: skills are scored on
  frontmatter compliance (description length, “USE FOR:” triggers *and*
  “DO NOT USE FOR:” anti-triggers, `compatibility`), and the repo ships a
  test harness with acceptance criteria + scenarios (README: 129 skills,
  1,169 scenarios) and a `skill-creator` guide emphasising “concise is key”,
  fresh-docs-first, and degrees of freedom.
- **[Recommendation]** Steal the process (trigger/anti-trigger descriptions,
  acceptance criteria per skill, eval prompts), not the skills. Correct
  licence (MIT) but wrong domain.
- Link: <https://github.com/microsoft/skills>

## 5. `trailofbits/skills` — Trail of Bits security skills (top security source)

- [Verified] 8,731 stars, 765 forks, pushed 2026-12-02. Repo description:
  “Trail of Bits skills for security research, vulnerability detection, and
  audit workflows”. **99 `SKILL.md` files** across plugin bundles.
- [Verified] `LICENSE` head reads *Attribution-ShareAlike 4.0 International*
  — the repo (or at least its text) is **CC-BY-SA-4.0**. ShareAlike is a
  copyleft condition on adapted text: copying `SKILL.md` prose into CyberOps
  would likely obligate licensing adaptations under CC-BY-SA. **[Assumption —
  not legal advice]** Agent 1/the project owner must decide CyberOps'
  licence before any verbatim reuse. Safest path: rewrite concepts in own
  words, cite primary sources (e.g. FIRST CVSS spec), keep attribution note.
- Relevant inventory [Verified by tree]: `cvss-scoring`,
  `burpsuite-project-parser`, `static-analysis/{codeql,semgrep,sarif-parsing}`,
  `supply-chain-risk-auditor`, `yara-authoring/yara-rule-authoring`,
  `agentic-actions-auditor`, `audit-context-building`, `sharp-edges`,
  `differential-review`, `variant-analysis`, plus smart-contract scanners
  (Algorand/Cairo/Cosmos/Solana/Substrate/TON), fuzzing/testing-handbook
  skills, and others.
- `cvss-scoring` was read in full. Strengths [Verified]: `allowed-tools:
  Read` only; refuses non-vulnerability input; asks the user when
  exploitability metrics are undetermined instead of guessing; flags assumed
  impacts `[ASSUMED]`; CVSS **v4.0** semantics correct (AT vs AC, UI
  Passive/Active, subsequent-system SC/SI/SA replacing Scope); outputs vector
  + FIRST calculator link and explicitly *does not compute the numeric
  score*; self-check checklist. Weaknesses: CC-BY-SA (above); v4.0-only
  (orgs on v3.1 need their own guide — the skill itself says so).
- **[Recommendation]** Phase 2 source, in this order: (1) concepts for a
  CyberOps-owned CVSS advisory skill (draft provided, rewritten);
  (2) `yara-rule-authoring` + `supply-chain-risk-auditor` concepts for
  forensics/dependency capabilities; (3) `static-analysis` if/when CyberOps
  reviews *authorised source code*. Not a source for recon/HTTP/TLS skills —
  it has none. Do not vendor the plugin bundles wholesale.
- Link: <https://github.com/trailofbits/skills>

## 6. `OpenOSINT/OpenOSINT` — passive OSINT agent

- [Verified] 2,074 stars, MIT, pushed 2026-12-07; Python package (repo
  ~55 MB); homepage <https://openosint.tech>. Exactly **2 skills**:
  `skills/osint/SKILL.md`, `skills/exposure/SKILL.md`. Full text of both read.
- [Verified] `osint` skill: passive-by-default rules (never `--allow-active`
  / `OPENOSINT_ALLOW_ACTIVE` / scrape/username/email/subdomain brute-force
  unless explicitly requested by name); authorisation rule; evidence rule
  (“every finding cites its tool call”, `claim [tool: args]`); “summaries are
  leads, not proof”; tool chain `exposure → dns → rdap → whois → dorks →
  gdelt`; report format (Target/scope, Findings, Not checked, Leads).
- [Verified] Execution model: `uvx --from openosint==2.38.2 openosint
  --json …` — pinned version, good — but still *downloads and runs
  third-party Python from PyPI at invocation*. `exposure`'s TLS/header
  checks “connect to the domain on port 443” (disclosed honestly; a
  `--checks email,registration` zero-contact mode exists and is ungraded).
  `ip` queries ipinfo.io (unkeyed low volume); keyed extras exist for Shodan,
  Censys, VirusTotal, AbuseIPDB, breach data.
- Non-standard frontmatter (`argument-hint`) — harmless in OpenCode, ignored
  by spec-strict clients. Licence field present in-skill (`MIT`).
- **[Recommendation]** Adopt the *rules and checklists* into CyberOps-owned
  skills (drafts do). **Reject the `uvx` execution model for production**:
  CyberOps must own/pin its tool wrappers; a skill that pipe-runs a
  third-party package defeats auditing. Revisit only if Agent 1 vendors and
  pins the package in Docker with a hash/SBOM.
- Link: <https://github.com/OpenOSINT/OpenOSINT>

## 7. `UseOSINT/Skills` — OSINT instruction library

- [Verified] 79 stars, MIT, **pushed 2026-08-03** (oldest of the shortlist —
  maintenance lag **[Assumption]** to confirm before any reliance). 29
  skills, all instruction-only (no bundled code seen in the two read:
  technique prose + shell one-liners for the reader's own tools).
- Read in full: `recon-a-domain-passively`, `find-hidden-subdomains`.
  Strengths [Verified]: excellent passive methodology — CT logs first
  (crt.sh wildcard query `curl … | jq …`), SAN analysis, wildcard-cert
  blindness, bundled-CDN-cert false positives, saturation stopping rule,
  separate inventory/attribution confidence grades, explicit grey-zone
  taxonomy (CT/passive-DNS = no target traffic; resolution = resolver
  traffic; brute-force/HTTP probing = active). `find-hidden-subdomains`
  correctly flags `httpx` probing as active.
- Weaknesses [Verified]: `recon-a-domain-passively` has
  `disable-model-invocation: true` and **chains to 8+ sibling skills**
  (`who-owns-this-domain`, `find-exposed-servers`, `x-ray-a-company`, …)
  plus `../../ETHICS.md` and `reference/*.md` files — copying one skill
  alone breaks its links and workflow. Assumes `subfinder`/`amass`/`dnsx`
  installed. Suggests crt.sh's read-only Postgres (`guest` user) — a free
  shared service; terms/rate-limit risk. Long bodies (the recon skill alone
  is well over the 500-line guidance when references are counted).
- **[Recommendation]** Best *methodology* source for the passive-recon
  capability; rewrite as one self-contained CyberOps skill with own
  wrappers (draft provided). Do not install the 29-skill pack.
- Link: <https://github.com/UseOSINT/Skills>

## 8. `mdpsec/bug-bounty-hunting-prompts`

- [Verified] 1,035 stars, MIT, pushed 2026-12-07, tiny repo (~213 KB).
  13 skills: `bb-recon, bb-access, bb-hunt, bb-sweep, bb-triage,
  bb-browser-walk, bb-closeout, bb-critical-hunt, bb-duplicate-check,
  bb-pre-gate-escalation, bb-triage-gate, bb-validate-escalate,
  bb-verify-escalate`.
- [Verified] `bb-recon/SKILL.md` read: a thin dispatcher — “Your instructions
  are in `references/phase-00-recon.md`” (not read; audit is therefore
  **partial**), requiring runner substitutions (`{{target}}`, `{{scope}}`,
  `$YOUR_HUNT_BIN`, `YOUR_*` integrations resolved by grepping its own
  references) and emitting ~8 `hunt/` + `raw/` artefacts. Model: a
  bug-bounty *programme* with platforms, handles, account setup, duplicate
  checks. CyberOps' model is a user-authorised assessment of their own
  site — different scope object, different artefacts. Phase-0-only surface
  mapping (live hosts, auth surface, JS/API inventory) is also *more*
  active than CyberOps phase 1 permits.
- **[Recommendation] Defer.** Revisit only if CyberOps grows a genuine
  bug-bounty programme workflow, and then only after a full read of
  `references/`. Nothing here is needed for the initial three capabilities.
- Link: <https://github.com/mdpsec/bug-bounty-hunting-prompts>

## 9. `Batman0506/openclaw-sec-skills` — reject

- [Verified] 350 stars, MIT, pushed 2026-06-25 (stale vs peers). Git tree
  contains **zero `SKILL.md` files**: `README.md`, `run-collect.sh`, and
  `scripts/{auto-collect,audit-v2,audit-v3,cleanup*,rebuild-readme,
  add-batch*,add-new-skills}.py` — i.e. a *collection/maintenance script
  bundle*, not skills. Despite the name, there is nothing spec-conformant
  to install, and the collector scripts themselves are unaudited code that
  presumably fetches third-party content.
- **[Recommendation] Reject.** Name-evidence mismatch destroys trust: a
  "skills" repo with no skills, whose payload is scripts for collecting
  other skills. Revisit only if a future revision ships actual `SKILL.md`
  files that someone has read in full.
- Link: <https://github.com/Batman0506/openclaw-sec-skills>

## 10. `califio/skills` — reject for initial release

- [Verified] 87 stars, MIT, pushed 2026-04-30, repo ~16 KB. Exactly **1**
  skill: `plugins/php-unserialize-audit/skills/php-unserialize-audit/SKILL.md`
  (Claude Code plugin / Codex skill for AI-assisted security research and
  code auditing, per repo description). The skill text was not read in
  depth in this research — there was no need: its subject (PHP
  unserialize audit of source code) is outside the initial three
  capabilities, and a single-skill repo offers no maintenance track record
  to evaluate.
- **[Recommendation] Reject for initial release.** Note for a possible
  phase-3 authorised *code-audit* capability, subject to the full audit
  gate in `THIRDPARTYSKILLAUDIT.md` §5 at that time.
- Link: <https://github.com/califio/skills>

## 11. `snyk/agent-scan` — scanner, not a skill source

- [Verified] 3,311 stars, Apache-2.0, pushed 2026-12-09. Scans agents, MCP
  servers, and skills for prompt injections, sensitive-data handling, and
  hidden payloads. Described fully in `THIRDPARTYSKILLAUDIT.md` §4,
  including its own warnings (requires Snyk token; scanning MCP configs can
  execute commands; CLI output experimental across v0.5.x/v0.6+).
- **[Recommendation]** Candidate for a *sandboxed, pinned, phase-2 pilot*
  as an audit aid. Never a substitute for reading a skill, and never run
  on the host with production credentials.

## 12. Cross-repository conclusions

1. **No reputable off-the-shelf skill covers CyberOps' three initial
   capabilities.** Anthropic and Microsoft have none for web recon/HTTP/TLS;
   Trail of Bits is code-audit-focused; the OSINT repos are closest but
   carry execution/scope problems. CyberOps must author its own skills —
   which is what the drafts in `skills-recommendations/proposed/` do.
2. **Licence is the deciding constraint twice:** Trail of Bits CC-BY-SA-4.0
   (rewrite, don't copy) and Anthropic's absent repo licence (per-skill
   checks). Until the project owner sets CyberOps' licence, every reuse
   decision stays provisional.
3. **VoltAgent is a map, not a territory.** Its own "curated, not audited"
   notice, the ~21-vs-99 Trail of Bits lag, and mutable upstreams mean
   listing ≠ vetted. Use it for discovery; audit everything.
4. **Counts are marketing.** Microsoft advertises 174/175 skills vs 216 in
   its tree; Anthropic has 19 real skills. Always count the tree, read the
   text, check the licence file.
5. **The reusable asset across all repos is discipline, not code:**
   passive-by-default rules, cite-your-evidence, confidence grading,
   `[ASSUMED]` flags, USE FOR / DO NOT USE FOR triggers, eval scenarios.
   CyberOps' drafts codify exactly those.

## Sources

GitHub repo pages + API metadata + raw-file fetches, 2026-12-09:
agentskills/agentskills, anthropics/skills, VoltAgent/awesome-agent-skills,
microsoft/skills, trailofbits/skills, OpenOSINT/OpenOSINT,
UseOSINT/Skills, mdpsec/bug-bounty-hunting-prompts,
Batman0506/openclaw-sec-skills, califio/skills, snyk/agent-scan.
Specifically read in full: Trail of Bits `cvss-scoring/SKILL.md`, OpenOSINT
`osint` + `exposure`, UseOSINT `recon-a-domain-passively` +
`find-hidden-subdomains`, mdpsec `bb-recon` (dispatcher only), Anthropic
`template/SKILL.md`. Everything else is metadata/tree-level — labelled as
such wherever it matters.