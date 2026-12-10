# Handoff to Agent 2 (v0.2) — interfaces you can rely on

Agent 1 owns everything below; Agent 2-owned paths (`docs/research/`,
`docs/security/`, `docs/skills-catalog/`, `skills-recommendations/`) were not
modified. Coordination notes for research/policy updates:

## Skill contract (enforced at discovery, fail-closed)

`skills/<id>/cyberops.json` now additionally requires:
- `capability` == skill directory/id (consistency now an error, not a warning)
- `inputs` — executable skills must contain `"target"`; offline skills name
  their evidence/description input
- `outputs` — non-empty (e.g. `evidence.record`, `report.json|markdown|html`)
- `permission` ∈ `allow|ask|deny`; `contact_tier` 0–3, Tier 3 rejected in
  phase 1, executable skills must be Tier ≥1, offline skills Tier 0

Execution goes through `src/cyberops/skills/execution.py::resolve_skill`:
unknown skill, `deny`, missing approval for `ask`, or manifest-tier ≠
tool-tier all refuse **before** any tool is constructed for contact.
`permission: ask` (http/tls) now requires a recorded approval on top of
attestation (`--approve-tier2` / API `approved:true`).

## If you revise skill drafts

Keep frontmatter spec-valid (name == directory, description ≤1024) and update
the matching `cyberops.json` **in the same change** — discovery will reject
drift. New executable skills also need: a builder entry keyed by manifest
`tool` in `orchestration/engine.py::_tool_for`, a tool class with
`contact_tier` matching the manifest, catalogue severity defaults, and tests.
SKILL.md prose remains guidance only; it cannot widen tier/tool/permission.

## Evidence/audit additions you may cite

Evidence records gained `approval` (nullable) and `provenance`
(`source: cli|api|local`, provider name). Audit entries are schema v1;
failures surface as `audit_errors` in outcomes instead of vanishing.
Redaction terms + retention days are config (`configs/default.json` /
`CYBEROPS_REDACTION_TERMS`, `CYBEROPS_EVIDENCE_RETENTION_DAYS`, CLI `prune`).

## Open items for Agent 2 / owner

- Severity-catalogue sign-off (unchanged from v0.1 report).
- Whether DKIM-selector discovery or a CT cache policy should enter phase 2
  (both still deliberately absent; CT degrades honestly on outage).
- CVSS-advisory wiring: skill exists and validates; app-side invocation for
  exploitable-class findings is still a future milestone, not implemented.
