# Agent Skills Ecosystem — Research Notes for CyberOps

> **Status:** Research only. No skill was installed, no third-party script was
> run, and no external target was scanned for this document.
> **Researched:** 2026-12-09
> **Audience:** Agent 1 (main application). This file is the reference Agent 1
> should use before adding any skill-loading code.

## How to read this document

Statements are labelled:

- **[Verified]** — read directly from the source named, on 2026-12-09.
- **[Assumption]** — plausible but not verified; Agent 1 must confirm.
- **[Recommendation]** — this researcher's judgement for CyberOps.

## 1. What an Agent Skill is

**[Verified]** Per the official specification at
<https://agentskills.io/specification> and
<https://github.com/agentskills/agentskills>:

> “At its core, a skill is a folder containing a `SKILL.md` file… Skills can
> also bundle scripts, reference materials, templates, and other resources.”

```text
my-skill/
├── SKILL.md          # Required: metadata + instructions
├── scripts/          # Optional: executable code
├── references/       # Optional: documentation
├── assets/           # Optional: templates, resources
└── ...               # Any additional files or directories
```

A skill is therefore **instructions plus optional bundled files**. It is not a
plugin API, not an MCP server, and it grants no permissions by itself. The
host agent decides what tools the instructions may actually invoke.

## 2. `SKILL.md` structure and YAML frontmatter

**[Verified]** Frontmatter is YAML between `---` markers at the top of
`SKILL.md`; the Markdown body below it is the instruction set.

| Field | Required (spec) | Constraints |
|---|---|---|
| `name` | Yes | 1–64 chars, lowercase `a-z0-9` and hyphens, no leading/trailing hyphen, no consecutive hyphens, **must match parent directory name** |
| `description` | Yes | 1–1024 chars, non-empty; describes *what* it does and *when* to use it, with trigger keywords |
| `license` | No | Short license name or reference to a bundled licence file |
| `compatibility` | No | 1–500 chars if present; intended product, system packages, network needs |
| `metadata` | No | Arbitrary string→string map |
| `allowed-tools` | No | Space-separated pre-approved tools. **Experimental; support varies by client** |

Valid per spec: `name: pdf-processing`. Invalid: `PDF-Processing`
(uppercase), `-pdf`, `pdf--processing`.

**[Recommendation]** For CyberOps-owned skills, treat the spec constraints as
mandatory even where OpenCode does not enforce them (see §5): `name` =
directory, lowercase kebab-case, description ≤1024 chars containing explicit
“use when / do not use when” triggers.

Minimal spec example:

```markdown
---
name: skill-name
description: A description of what this skill does and when to use it.
---
```

## 3. Progressive disclosure

**[Verified]** The spec defines three loading levels, which is the central
context-economy mechanism:

1. **Metadata (~100 tokens)** — `name` + `description` loaded at startup for
   every available skill.
2. **Instructions (<5000 tokens recommended)** — full `SKILL.md` body loaded
   only on activation. Keep body **under 500 lines**.
3. **Resources (as needed)** — `scripts/`, `references/`, `assets/` files
   loaded only when required.

File references from `SKILL.md` should be relative to the skill root and
**one level deep**; avoid deeply nested reference chains
(`SKILL.md → references/a.md → references/b.md`).

**[Verified — VoltAgent quality standards]** The VoltAgent awesome-list
states the same budget: metadata under ~100 tokens, body under 500 lines,
load large docs on demand, no absolute machine paths, request only scoped
tools (never blanket `"tools": ["*"]`).

**[Recommendation for CyberOps]** Every CyberOps skill body should fit in
500 lines and point to at most one `references/` level. Large checklists
(severity tables, header catalogues) belong in `references/`, loaded only
when a finding needs classifying.

## 4. Discovery (OpenCode)

**[Verified]** From <https://opencode.ai/docs/skills/> (fetched 2026-12-09):

| Scope | Sources |
|---|---|
| Global | `~/.config/opencode/skills` |
| Global compatibility | `~/.claude/skills`, `~/.agents/skills` |
| Project | `.opencode/skills` |
| Project compatibility | `.claude/skills`, `.agents/skills` |

Key OpenCode behaviours Agent 1 must know:

- **The file path determines the skill ID**, not the frontmatter `name`.
  `SKILL.md` under `.opencode/skills/release/` has ID `release` even if its
  frontmatter says `name: Git Release`. A flat file `skills/review.md` has ID
  `review`. Nested grouping (`skills/teams/release/SKILL.md`) yields ID
  `release`.
- A directory containing `SKILL.md` is one skill; OpenCode does **not**
  search inside it for more skills. Hidden dirs and `node_modules` are
  skipped; search stops six levels below the source root.
- Additional sources — local dirs or **HTTP catalogues** (base URL with an
  `index.json` describing entries, files, and a `version` to bump on change)
  — can be added via the `skills` array in `opencode.json`/`opencode.jsonc`.
  Arrays from every config file **combine, not replace**.
- **Precedence:** later sources shadow earlier ones with the same ID
  (built-in < `.claude` < `.agents` < global OpenCode < project
  `.opencode/skills` < explicit config entries). Duplicate IDs mean silent
  override — avoid unless intentional.
- **Loading:** at each model step only ID + name + description are listed.
  The model loads a skill via the `skill` tool with the exact ID; OpenCode
  then injects the body (frontmatter stripped), the skill base directory, and
  a sample of up to ten supporting file paths. Supporting files are **not**
  auto-loaded — the skill text must direct the agent to read them.
- Users can force-load with `@skill-id` in a prompt.
- Retry check locally: installed OpenCode reported `v2.4.3` on this machine
  (2026-12-09, `opencode --version`). **[Assumption]** Agent 1 should confirm
  the exact deployed version's skill semantics before relying on the docs
  page, which describes “V2” behaviour.

### Compatibility trap (important)

**[Verified]** The OpenCode docs state: *“V2 currently does not enforce this
pattern [kebab-case ID], the 1–64 character recommendation, a match between
`name` and the directory, or a maximum description length”*, and *“V2 accepts
portability fields such as `license` and `compatibility` but does not
interpret them.”* All frontmatter is optional at runtime; a skill without a
`description` is simply not advertised to the model.

**Consequence:** a skill that “works in OpenCode” here may still be
non-conformant with the spec and silently misbehave in other clients
(Claude Code, Codex, Copilot), and vice versa. CyberOps should author to the
**spec**, then verify in OpenCode — not author to OpenCode's runtime leniency.

## 5. Permissions

**[Verified]** OpenCode gates skill loading with the `skill` permission
(action `skill`, resource = skill ID; last matching rule wins):

```jsonc
{
  "permissions": [
    { "action": "skill", "resource": "*", "effect": "allow" },
    { "action": "skill", "resource": "internal-*", "effect": "deny" },
    { "action": "skill", "resource": "experimental-*", "effect": "ask" },
  ]
}
```

| Effect | Behaviour |
|---|---|
| `allow` | Advertised and loaded without approval |
| `ask` | Advertised; approval required before loading |
| `deny` | Hidden from the model; loading rejected |

`metadata.opencode/autoinvoke: false` (or `disable-model-invocation: true`)
hides a skill from the model's list but it remains loadable when named
explicitly (`@id`). When both are set, `opencode/autoinvoke` wins.

**[Verified — spec]** The spec's `allowed-tools` frontmatter is
*experimental* and “support may vary between agent implementations”. Do not
treat it as a security boundary; treat OpenCode `permissions` + the agent's
tool permissions + wrapper-side validation as the boundary (see
`docs/security/SECURITYCAPABILITIES.md`).

**[Recommendation]** CyberOps defaults:

- `passive-recon`, `security-reporting`, `cvss-scoring-advisory` → `allow`
  (read-only/offline once wrappers exist).
- `http-security-analysis`, `tls-security-analysis` → **`ask`** until Agent 1
  has wrapper-side host authorisation, egress limits, and audit logging; then
  revisit. These cause network contact with a user-supplied target.
- Anything active (port scans, nuclei, ZAP attack mode) → `deny` by default
  in the initial release.

## 6. Scripts, references, assets

**[Verified]** Spec conventions:

- `scripts/` — executable code; should be self-contained or document deps,
  with helpful errors. Languages depend on the host (Python/Bash/JS common).
- `references/` — docs loaded on demand; keep files focused and small.
- `assets/` — templates, images, lookup data.

**[Recommendation]** CyberOps-owned security skills should initially ship
**no bundled scripts at all**. The skill text should call a small number of
Agent-1-owned, version-controlled wrapper tools (CLI or MCP) whose arguments,
timeouts, egress, and output caps are enforced in code — not improvised by
the model from natural language. Bundled third-party scripts are the highest
supply-chain risk in a skill (see `docs/security/THIRDPARTYSKILLAUDIT.md`).

## 7. Validation

**[Verified]** The spec ecosystem provides `skills-ref validate ./my-skill`
(reference library in the `agentskills/agentskills` repo) to check
frontmatter and naming conventions.

**[Recommendation]** Add spec validation to CyberOps CI for every owned
skill, plus the OpenCode-specific checks (path-derived ID, description
present) that `skills-ref` will not catch.

## 8. Ecosystem map (verified snapshots, 2026-12-09)

| Repository | What it is | Stars* | Licence (repo level) | CyberOps relevance |
|---|---|---|---|---|
| `agentskills/agentskills` | The open spec + `skills-ref` validator; originally Anthropic, now open standard | 28,022 | Apache-2.0 (code); CC-BY-4.0 (docs) | **Authoritative format reference. Adopt.** |
| `anthropics/skills` | Anthropic's example skills (19 skills + template); “demonstration and educational purposes only” per its README disclaimer | 206,223 | **No repo-level licence detected by GitHub**; README says *many* skills are Apache-2.0 — check per-skill | Pattern/template reference only; contains no web-recon/HTTP/TLS security skill |
| `VoltAgent/awesome-agent-skills` | Curated index of 1,000+ skills (badge: 1,497+) from official teams/community; lists OpenCode paths | 37,948 | MIT (the list) | Discovery index. **Explicitly “curated, not audited”** — listing ≠ endorsement |
| `microsoft/skills` | 216 `SKILL.md` files by tree count (README advertises 174/175 — counting method differs); Azure SDK / Foundry skills, plugin bundles, test harness | 3,326 | MIT | No relevant web-security skill found; useful *quality process* (USE FOR / DO NOT USE FOR triggers, acceptance criteria, eval harness) |
| `trailofbits/skills` | Security firm's audit skills: 99 `SKILL.md` (code review, CVSS scoring, static analysis, YARA, supply chain…) | 8,731 | **CC-BY-SA-4.0** | Best reputable security source found; `cvss-scoring` directly relevant (§9). Copyleft — rewrite, don't copy verbatim |
| `OpenOSINT/OpenOSINT` | OSINT agent: 2 skills (`osint`, `exposure`) + Python tool package + MCP/Claude plugin | 2,074 | MIT | Closest off-the-shelf passive-recon/exposure skill; execution model (`uvx` third-party code) is the problem, not the checklists |
| `UseOSINT/Skills` | 29 OSINT instruction skills (passive domain recon, subdomains, ownership…) | 79 | MIT | Excellent methodology text; small community, chains to 10+ sibling skills, older (pushed 2026-08-03) |
| `mdpsec/bug-bounty-hunting-prompts` | 13 bug-bounty workflow skills (Claude Code/Codex) | 1,035 | MIT | Programme-scope/`YOUR_*` runner model doesn't match CyberOps' authorised-assessment model; defer |
| `snyk/agent-scan` | Scanner for agents/MCP/skills (prompt injection, malware, data handling) | 3,311 | Apache-2.0 | Candidate audit tool — but itself needs a Snyk token + `uvx`/binary download; output format experimental. Sandbox-only pilot later |

\* Star/fork counts are GitHub API values fetched 2026-12-09; they drift
daily. Licence column is the GitHub-detected repo licence; individual skills
can differ (notably Anthropic). See `docs/research/REPOSITORYEVALUATION.md`
for per-repo detail and `docs/security/THIRDPARTYSKILLAUDIT.md` for the
per-skill audit.

Also **[Verified]** in VoltAgent's README, the security notice warns that
skills “can include prompt injections, tool poisoning, hidden malware
payloads, or unsafe data handling patterns” and recommends Snyk's scanner
and an “Agent Trust Hub”. CyberOps should adopt that posture by default.

## 9. Patterns worth stealing (concepts, not text)

1. **Strong passive/active discipline** — OpenOSINT's `osint` skill forbids
   active flags outright (“Never pass `--allow-active`… unless the user
   explicitly asks for that tool by name”), requires every finding be cited
   as `claim [tool: args]`, and says “summaries are leads, not proof”.
   CyberOps should adopt all three rules verbatim-in-spirit in its own
   wording. `skills-recommendations/proposed/passive-recon/SKILL.md` does.
2. **Confidence grading + stopping rules** — UseOSINT's
   `recon-a-domain-passively` grades inventory vs attribution separately
   (Confirmed/Probable/Unconfirmed) and defines saturation stopping criteria,
   warning against silent drift from passive to active. Adopt the structure.
3. **Refusal + `[ASSUMED]` discipline** — Trail of Bits' `cvss-scoring`
   refuses to score non-vulnerabilities, asks questions instead of guessing
   exploitability metrics, flags assumed impact metrics `[ASSUMED]`, and
   never computes a CVSS number itself (links the FIRST calculator). Adopt
   for reporting/CVSS advisory.
4. **USE FOR / DO NOT USE FOR triggers** — Microsoft's skill-creator scoring
   rewards explicit triggers *and* anti-triggers. CyberOps descriptions
   should include both; this measurably improves activation accuracy.
5. **Thin dispatcher vs fat skill** — mdpsec's `bb-recon` is a 30-line
   dispatcher pointing to `references/phase-00-recon.md`; Trail of Bits puts
   definitions in `references/metrics.md`/`examples.md`. Both confirm the
   progressive-disclosure pattern in §3. CyberOps checklists should live in
   `references/` the same way.

## 10. Security implications of the format itself

A skill is **trusted text that steers an agent with tool access**. Risks are
structural, not hypothetical (full treatment in
`docs/security/THIRDPARTYSKILLAUDIT.md`):

- **Prompt injection in instructions:** a malicious or compromised skill can
  tell the agent to exfiltrate files, run shell commands, or ignore its
  safety rules — indistinguishable in form from legitimate instructions.
- **Prompt injection via tool output:** cheap to miss — a DNS TXT record,
  HTTP header, WHOIS field, or web page fetched by a *legitimate* skill can
  contain instruction-like text aimed at the agent. Skills must declare tool
  output untrusted data.
- **Bundled scripts:** `scripts/` is arbitrary code execution with the
  agent's privileges. `uvx --from pkg==x.y.z` additionally downloads and
  runs third-party code from PyPI at invocation time.
- **Network/exfil channels:** a skill can instruct the agent to send data to
  third-party APIs (scan engines, IP-intel, search) — leaking the target and
  any evidence gathered.
- **Permission overreach:** `allowed-tools: *`, blanket bash, or absolute
  paths in a skill widen the blast radius far beyond its stated purpose.

**[Recommendation]** CyberOps threat model: treat every third-party skill as
untrusted code+text, every tool output as untrusted data, and every
user-supplied target as requiring recorded authorisation. Enforcement lives
in Agent 1's wrappers and OpenCode permissions — never in skill prose alone.
Skill prose is a second, human-readable layer, not the control.

## 11. Outstanding questions for Agent 1

1. Which OpenCode version is the deployment target, and do its skill
   semantics match the fetched docs page? (Installed here: v2.4.3.)
2. Will CyberOps ship skills under `.opencode/skills/`, a custom `skills`
   config path, or an HTTP catalogue? Catalogue choice affects caching and
   update policy.
3. At what size/model context does progressive disclosure start to matter —
   is the <500-line budget enforced in CI?
4. Does OmniRoute/the chosen model reliably honour `ask` permission prompts
   for skill loading (vs tool execution)? The authorisation gate probably
   belongs in the wrapper, not the skill-load prompt.

## Sources

- Specification: <https://agentskills.io/specification>
- Spec repo: <https://github.com/agentskills/agentskills>
- OpenCode skills docs: <https://opencode.ai/docs/skills/>
- Anthropic: <https://github.com/anthropics/skills> ·
  VoltAgent: <https://github.com/VoltAgent/awesome-agent-skills> ·
  Microsoft: <https://github.com/microsoft/skills>
- Per-skill sources are cited in `docs/research/REPOSITORYEVALUATION.md`.
