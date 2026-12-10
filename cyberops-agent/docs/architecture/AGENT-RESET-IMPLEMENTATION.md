# Agent reset: implementation and release status

## Objective and retained components

The active assessment entry point is the root `python3 run.py`. It runs a
single-operator website assessment through OmniRoute with a bounded tool-call
loop. Existing v0.2.1 evidence storage, JSONL audit logging, sanitizer,
target/IP validation, deterministic HTTP catalogue, Agent Skills registry,
and report escaping were retained and reused.

The v0.3 supervisor, dashboard, and fixed-capability API remain in the
repository for compatibility. They are no longer the default assessment
interface and do not render the dynamic agent progress stream. No files were
deleted, and no Git history or staging state was changed.

## Assessment flow

1. Collect target URL, exact authorized hostname scope, mode, and a named
   authorization attestation.
2. Check Docker and the existing OmniRoute Compose service. Start it only if
   no project containers are present, wait for health, authenticate to
   `/v1/models`, require the exact configured model, and send a forced tool
   call as a readiness canary.
3. Validate the exact hostname and resolve every address. Public assessment
   requests are pinned to a checked IP; the local lab exception accepts only
   loopback addresses on every resolution.
4. Record initial DNS, homepage HTTP, bounded HTTPS certificate/protocol
   analysis when applicable, and robots/sitemap observations. Ambiguous TLS
   probe failures remain inconclusive rather than being reported as refusals.
5. Send the inventory and skill metadata to OmniRoute. One model tool action
   is executed per turn; skill instructions load only when selected. Tool
   requirements enforce relevant skill activation.
6. Keep deterministic observations and potential model interpretations
   separate, cite actual evidence IDs, and save evidence integrity hashes and
   JSON, Markdown, and HTML reports.

The model receives concise action reasons and tool results, not hidden
chain-of-thought. The tool registry contains no shell or arbitrary Python
execution. Skills are workflow guidance and cannot grant permission or expand
scope.

## Safety and coverage

The initial tools cover HTTP inspection, same-origin crawling, DNS/TLS,
robots/sitemap parsing, HTML link and form inventory, static JavaScript route
inspection, common-path OpenAPI discovery, security-header/cookie analysis,
and evidence recording. Requests are GET-only. Redirects stay within the
original origin, query-bearing URLs are not fetched, likely state-changing
GET paths are refused, forms are never submitted, and API operations are not
executed. Bodies and every request dimension are bounded.

The tool currently does not render JavaScript, authenticate, test access
control, exploit, fuzz, brute force, or prove impact through active behavior.
`confirmed_observation` means a deterministic response/configuration fact;
it does not mean confirmed exploitability. Model interpretations remain
potential and require evidence IDs, impact, remediation, and a responsible
activated skill.

`skills/sources.lock.json` records reviewed OWASP WSTG and Cheat Sheet Series
commit/license pins. New skill bodies are authored in this repository;
references are read on demand, and scripts are never automatically executed.

## Verification and release readiness

The unit/integration suite exercises an observation-driven, test-only fake
planner against CyberOps' multi-page loopback lab. This proves local tool
execution, skill activation, adaptive action choice, evidence-backed report
generation, and evidence hash verification inside the test harness. It does
not prove live OmniRoute inference.

Live inference readiness is blocked until `OMNIROUTE_API_KEY` and an available
tool-capable `OMNIROUTE_MODEL` are supplied. The demo command refuses to start
the lab before the authenticated canary succeeds. No public assessment target
was contacted during this implementation.

The package metadata and `__version__` remain aligned at `0.2.1`; no release
version was changed. Because the installed `cyberops` command now enters the
agent workflow, I recommend `0.3.0` for a published release after reviewing
console-script compatibility. Wheel packaging was not validated for a
published distribution. The legacy dashboard/API remain fixed-workflow
surfaces, so treat this as a controlled proof-of-concept CLI until those
compatibility paths are reviewed and live OmniRoute inference is demonstrated.

Current test results are recorded in the package [README](../../README.md).
