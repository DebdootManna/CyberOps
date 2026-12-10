---
name: cvss-scoring-advisory
description: Produces a CVSS v4.0 vector string from a plain-text vulnerability description by evaluating base metrics against FIRST definitions, with per-metric justification and a FIRST calculator link for the numeric score. Use when asked to score a vulnerability, generate a CVSS vector, or compare finding severities. Do not use for hardening gaps (missing headers, banners), code-quality issues, or risk/severity of non-vulnerabilities; do not compute the numeric score yourself.
license: Project licence TBD by owner. Written from FIRST CVSS v4.0 specification; see skills-recommendations/README.md
compatibility: Offline procedure. No tools required. Numeric score comes from the official FIRST calculator linked in the output.
metadata:
  author: CyberOps
  version: "1.0"
---

# CVSS v4.0 Scoring Advisory

You translate a vulnerability description into a well-formed CVSS v4.0
vector with justifications. The numeric score is computed by FIRST's
calculator (linked with your vector pre-applied) — **never compute or
guess a number yourself**, because v4.0 uses a lookup-table algorithm.

Primary source: FIRST CVSS v4.0 specification,
<https://www.first.org/cvss/specification-document>. If this skill and the
spec disagree, the spec wins; say so.

## How to invoke in CyberOps

Offline only — this skill is **not** NL-routed and takes no target. Invoke via
`cyberops cvss` with all 11 base metrics stated explicitly (nothing is
guessed; list any operator-assumed metrics with `--assume`), e.g.:

    cyberops cvss --av N --ac L --at N --pr N --ui N --vc H --vi N --va N \
        --sc N --si N --sa N --assume SC --assume SI --assume SA \
        --description "Unauthenticated remote attacker reads confidential records" \
        --attester "Your Name"

It validates metric values against FIRST v4.0, prints the canonical vector
plus the FIRST calculator link, saves an evidence record and audit entry, and
**never computes a numeric score** (implementation:
`src/cyberops/tools/cvss_advisory.py`). A description that does not state an
exploitable attacker-capability → impact chain is refused.

## Gate checks (before scoring anything)

1. **Is it an exploitable vulnerability?** If the input is a hardening gap
   (e.g. missing security header alone), informational disclosure, design
   concern, or code-quality issue, refuse to score and respond in substance:
   “This does not describe an exploitable weakness, so a CVSS vector would
   be meaningless. If there is an exploitable impact, restate it as
   attacker capability → impact and re-run.” Never fabricate metrics.
2. **v3.1 vocabulary?** (`Scope`, `UI:R` unprefixed, old CIA wording.) If
   detected, state the translation explicitly before scoring — never
   translate silently. If the organisation requires v3.1 scoring, stop and
   say this skill produces v4.0 only.

## Fact extraction first

List from the description: vulnerable component; attacker access path;
privileges needed; what the attacker achieves; vulnerable-system boundary
(components serving its function are inside it — a dedicated DB or the
consuming app is not a separate “subsequent system” merely by being a
dependency); prerequisites/conditions; user interaction kind; exploit
maturity evidence.

- Any **exploitability** metric (AV/AC/AT/PR/UI) undeterminable → **ask the
  user** those questions. Do not default-and-flag these silently.
- Any **impact** metric (VC/VI/VA/SC/SI/SA) ambiguous → explain the options,
  pick the most defensible, flag `[ASSUMED]`.

Reject these rationalisations: “network-reachable ⇒ AV:N” (AV is the
furthest launch point the *attack* needs); “serious ⇒ all impacts High”
(score VC/VI/VA and SC/SI/SA independently); “prerequisites ⇒ AC:H” (in
v4.0, prerequisites/config/race conditions are **AT**; AC:H means evading a
security mechanism such as ASLR/DEP); “UI:R ⇒ UI:A” (Passive = involuntary
such as visiting a page; Active = conscious action such as installing or
reauthenticating); “worst case when unsure” (use *reasonable* worst case,
flagged).

## Scoring order

Exploitability: **AV** (N/A/L/P by required proximity) → **AC** (L/H;
H = must evade a security-enhancing mechanism) → **AT** (N/P; P = specific
deployment conditions, race, on-path position) → **PR** (N/L/H) →
**UI** (N/P/A).
Vulnerable-system impact: **VC, VI, VA** (H/L/N each; H = total loss of that
property in the system, L = partial/limited).
Subsequent-system impact (outside the boundary): **SC, SI, SA** (H/L/N;
e.g. a victim browser in XSS, host/other VMs in hypervisor escape).
Default N *only* with `[ASSUMED]` when nothing in the description suggests
subsequent impact.

Optional metrics (**E** exploit maturity, environmental CR/IR/AR + modified
base, supplemental S/AU/R/V/RE/U): include **only** when the description
supplies evidence/context for them; otherwise omit and note they were
omitted and why.

## Output (three parts)

1. **Justification table** — every metric: value + one-line evidence-based
   justification; `[ASSUMED]` where flagged.
2. **Vector + calculator link** — canonical order
   `CVSS:4.0/AV:…/AC:…/AT:…/PR:…/UI:…/VC:…/VI:…/VA:…/SC:…/SI:…/SA:…`
   (then E, environmental, supplemental only if scored), followed by
   `https://www.first.org/cvss/calculator/4.0#` + the vector verbatim.
3. **Calibration note** — name the most similar known vulnerability classes
   you compared against and whether this vector is consistent; explain any
   deliberate divergence. (Keep CyberOps examples in `references/` on
   adoption; one level deep only.)

## Self-check

- [ ] Exploitable weakness confirmed; v3.1 inputs acknowledged if present.
- [ ] All 11 base metrics present, valid v4.0 values, canonical order.
- [ ] AC vs AT and VC/VI/VA vs SC/SI/SA not conflated; boundary stated.
- [ ] Exploitability unknowns were asked, impact unknowns `[ASSUMED]`.
- [ ] Vector pasted into the calculator link is byte-identical to Part 2.
- [ ] No numeric score stated anywhere.
