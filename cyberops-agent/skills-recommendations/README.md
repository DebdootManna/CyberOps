# Skills Recommendations — Proposed CyberOps-Owned Skills

**Status: DRAFTS FOR AGENT 1. These skills are NOT installed.** They live
outside every OpenCode discovery path (`.opencode/skills/`, `~/.config/...`)
and will not load until Agent 1 deliberately adopts them.

## Contents

| Draft | Capability | Contact tier | Depends on (Agent 1 must build) |
|---|---|---|---|
| `proposed/passive-recon/SKILL.md` | Passive web reconnaissance | 0–1 | `cyberops-recon` wrapper (dig/RDAP/crt.sh → JSON evidence) |
| `proposed/http-security-analysis/SKILL.md` | HTTP security analysis | 2 (one request) | `cyberops-http-check` wrapper |
| `proposed/tls-security-analysis/SKILL.md` | TLS security analysis | 2 (budgeted handshakes) | `cyberops-tls-check` wrapper |
| `proposed/security-reporting/SKILL.md` | Structured reporting | Offline | Evidence JSON schema (SECURITYCAPABILITIES §7.1) |
| `proposed/cvss-scoring-advisory/SKILL.md` | CVSS v4.0 advisory | Offline | None |

Wrapper names above are **proposals**. If Agent 1 exposes these tools with
different names/shapes (CLI or MCP), amend the `SKILL.md` “How to call the
tool” sections to match — do not let the agent improvise equivalents
(free-form `curl`/`dig`/`openssl` typed from prose).

## Provenance and licences

- Written for CyberOps from primary sources (spec at agentskills.io, FIRST
  CVSS v4.0 spec, OWASP guidance) and concepts in MIT-licensed upstream
  skills (attributed in `docs/skills-catalog/INITIALSKILLCATALOG.md`).
- Trail of Bits' `cvss-scoring` (CC-BY-SA-4.0) contributed *concepts and
  discipline* only; its prose was not copied into the CVSS draft.
- No upstream `SKILL.md` is vendored here. No bundled `scripts/` — by design
  (see AGENTSKILLSECOSYSTEM.md §6).

## Adoption checklist for Agent 1

1. Set the project licence; update each draft's `license:` field.
2. Implement/auth wrappers; amend tool-call sections with real names.
3. Copy (not move) adopted drafts to `.opencode/skills/<id>/`.
4. `skills-ref validate` each; verify OpenCode ID + `@id` load (§4 of
   INITIALSKILLCATALOG acceptance tests).
5. Set OpenCode `skill` permissions per SECURITYCAPABILITIES §7.5.
6. Run lab-only acceptance tests before any real target.
