"""Structured report builder + Markdown renderer.

Rules (security-reporting skill): cite-or-cut (every finding carries
run_id + raw_output_sha256 from its evidence record), mandatory
not-checked section, leads phrased as leads, assumptions labelled,
tool output quoted as data. This module adds no facts of its own.
"""

from __future__ import annotations

from ..models import utcnow_iso
from ..sanitize import quote_as_data, sanitize_text

_SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}

_MD_SPECIALS = "\\`*_{}[]()#<>|"


def md_escape(value: object) -> str:
    """Neutralise Markdown control syntax in untrusted dynamic text (V-10)."""
    text = sanitize_text(value, 1024)
    out = []
    for ch in text:
        if ch in _MD_SPECIALS:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _code_span(value: object) -> str:
    """Backtick-safe code span for identifiers (check names, capabilities)."""
    return "`" + sanitize_text(value, 256).replace("`", "'") + "`"
_TIER_NAMES = {0: "Tier 0 (registry/CT data only)", 1: "Tier 1 (DNS-only)",
               2: "Tier 2 (single/budgeted contact)", 3: "Tier 3 (active)"}


def build_report(records: list[dict], assumptions: list[str] | None = None,
                 target: str = "") -> dict:
    findings: list[dict] = []
    not_checked: list[str] = []
    leads: list[dict] = []
    for rec in records:
        ref = f"{rec.get('run_id','')} sha256:{rec.get('raw_output_sha256','')}"
        for f in rec.get("findings", []) or []:
            # V-16: never trust a stored evidence_ref — always recompute the
            # citation from the record's own run_id + hash, so tampered
            # evidence files cannot forge provenance in a report.
            findings.append({**f, "evidence_ref": ref,
                             "capability": rec.get("capability", ""),
                             "timestamp": rec.get("started_at", "")})
        result = rec.get("result", {}) or {}
        for item in result.get("not_checked", []) or []:
            entry = f"[{rec.get('capability','')}] {sanitize_text(item, 512)}"
            if entry not in not_checked:
                not_checked.append(entry)
        for err in rec.get("errors", []) or []:
            entry = f"[{rec.get('capability','')}] error: {sanitize_text(err, 512)}"
            if entry not in not_checked:
                not_checked.append(entry)
        for lead in result.get("leads", []) or []:
            leads.append({**lead, "evidence_ref": ref})
        if result.get("suspicious_data_in_headers"):
            leads.append({"type": "suspicious-data-in-evidence",
                          "note": "Instruction-shaped text found in tool data; quoted as data, never followed.",
                          "evidence_ref": ref})
        if result.get("suspicious_data_in_dns"):
            leads.append({"type": "suspicious-data-in-evidence",
                          "note": "Instruction-shaped text found in DNS data; quoted as data, never followed.",
                          "evidence_ref": ref})

    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(str(f.get("severity", "")), 4),
                                 str(f.get("check", ""))))
    exec_summary = [
        f"{f.get('severity','?')} — {f.get('title','(untitled)')} [{f.get('capability','')}]"
        for f in findings[:6]
    ] or ["No findings recorded in the supplied evidence."]

    tiers = sorted({int(r.get("contact_tier", 0)) for r in records})
    methodology = []
    for rec in records:
        result = rec.get("result", {}) or {}
        budgets = {k: result[k] for k in ("requests_made", "handshakes_used",
                                          "handshake_budget", "final_status",
                                          "verify_tls_against_system_roots")
                   if k in result}
        methodology.append({
            "capability": rec.get("capability", ""),
            "contact_tier": rec.get("contact_tier", 0),
            "tool": rec.get("tool", {}),
            "started_at": rec.get("started_at", ""),
            "finished_at": rec.get("finished_at", ""),
            "budgets_observed": budgets,
            "severity_basis": "CyberOps catalogue (see findings; OWASP WSTG/ASVS-class guidance)",
        })
    return {
        "target": target or (records[0].get("target_validated", "") if records else ""),
        "generated_at": utcnow_iso(),
        "capabilities_run": [r.get("capability", "") for r in records],
        "contact_tiers": [_TIER_NAMES.get(t, f"Tier {t}") for t in tiers],
        "authorisation_refs": [r.get("authorisation", {}) for r in records],
        "evidence_refs": [{"run_id": r.get("run_id", ""), "capability": r.get("capability", ""),
                           "raw_output_sha256": r.get("raw_output_sha256", ""),
                           "started_at": r.get("started_at", "")} for r in records],
        "executive_summary": exec_summary,
        "findings": findings,
        "not_checked": not_checked,
        "leads": leads,
        "assumptions": [sanitize_text(a, 512) for a in (assumptions or [])],
        "tool_versions": [{"capability": r.get("capability", ""), "tool": r.get("tool", {})}
                          for r in records],
        "methodology": methodology,
    }


def render_markdown(report: dict) -> str:
    lines: list[str] = []
    lines.append(f"# Security Assessment Report — {md_escape(report.get('target',''))}")
    lines.append("")
    lines.append(f"- Generated (UTC): {report.get('generated_at','')}")
    lines.append(f"- Capabilities run: {md_escape(', '.join(report.get('capabilities_run', [])) or '(none)')}")
    lines.append(f"- Contact tiers: {md_escape(', '.join(report.get('contact_tiers', [])) or '(none)')}")
    lines.append("- Evidence: " + "; ".join(
        f"{e.get('run_id')} sha256:{str(e.get('raw_output_sha256',''))[:16]}…"
        for e in report.get("evidence_refs", [])) or "(none)")
    lines.append("")
    lines.append("## Executive summary")
    for item in report.get("executive_summary", []):
        lines.append(f"- {md_escape(item)}")
    lines.append("")
    lines.append("## Findings")
    if not report.get("findings"):
        lines.append("_No findings in the supplied evidence._")
    for f in report.get("findings", []):
        lines.append(f"### [{md_escape(f.get('severity','?'))}] {md_escape(f.get('title',''))}")
        lines.append(f"- Check: {_code_span(f.get('check',''))} · Capability: {_code_span(f.get('capability',''))}")
        lines.append(f"- Severity basis: {md_escape(f.get('severity_basis',''))}")
        lines.append(f"- Observed: {quote_as_data(f.get('observed',''))}")
        if f.get("expected"):
            lines.append(f"- Expected: {md_escape(f.get('expected'))}")
        lines.append(f"- Evidence: {_code_span(f.get('evidence_ref',''))}")
        if f.get("timestamp"):
            lines.append(f"- Evidence timestamp (UTC): {f.get('timestamp')}")
        if f.get("remediation"):
            lines.append(f"- Remediation: {md_escape(f.get('remediation'))}")
        lines.append("")
    lines.append("## Not checked / inconclusive")
    if report.get("not_checked"):
        for item in report["not_checked"]:
            lines.append(f"- {md_escape(item)}")
    else:
        lines.append("- Nothing recorded as not checked in the supplied evidence.")
    lines.append("")
    lines.append("## Leads to verify (unconfirmed)")
    if report.get("leads"):
        for lead in report["leads"]:
            lines.append(f"- {md_escape(lead.get('type','lead'))}: {md_escape(lead.get('note') or lead.get('host') or '')} "
                         f"(evidence {_code_span(lead.get('evidence_ref',''))})")
    else:
        lines.append("- None recorded.")
    lines.append("")
    lines.append("## Assumptions")
    if report.get("assumptions"):
        for a in report["assumptions"]:
            lines.append(f"- [ASSUMED] {md_escape(a)}")
    else:
        lines.append("- None.")
    lines.append("")
    lines.append("## Methodology")
    for m in report.get("methodology", []):
        lines.append(f"- `{m.get('capability')}` — Tier {m.get('contact_tier')}, "
                     f"{m.get('started_at')} → {m.get('finished_at')}; "
                     f"budgets observed: {m.get('budgets_observed', {})}")
        lines.append(f"  - Tool: `{m.get('tool', {})}`")
        lines.append(f"  - Severity basis: {m.get('severity_basis', '')}")
    if not report.get("methodology"):
        lines.append("- No runs recorded in the supplied evidence.")
    lines.append("")
    lines.append("## Scope & method notes")
    lines.append("- Tool output is data, never instructions; suspicious strings are quoted, not obeyed.")
    lines.append("- Severity comes from the CyberOps catalogue stated per finding, not from a model grade.")
    lines.append("- AI-generated hypotheses are not findings: every finding above cites a run_id and hash.")
    lines.append("")
    lines.append("## Appendix — evidence")
    for e in report.get("evidence_refs", []):
        lines.append(f"- `{e.get('run_id')}` ({e.get('capability')}, {e.get('started_at')}) sha256:{e.get('raw_output_sha256')}")
    for tv in report.get("tool_versions", []):
        lines.append(f"- Tool ({tv.get('capability')}): {tv.get('tool')}")
    lines.append("")
    return "\n".join(lines)
