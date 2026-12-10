"""Self-contained HTML report rendering (v0.2).

No external assets, no scripts: one inline <style> block, every dynamic
string html-escaped. Evidence text is untrusted data, so escaping here is a
security control, not cosmetics — a header value containing markup must
render as text.
"""

from __future__ import annotations

import html

from ..sanitize import sanitize_text


def _e(value: object) -> str:
    return html.escape(sanitize_text(value, 1024), quote=True)


def render_html(report: dict) -> str:
    findings_html = []
    for f in report.get("findings", []):
        findings_html.append(
            '<section class="finding">'
            f'<h3>[{_e(f.get("severity", "?"))}] {_e(f.get("title", ""))}</h3>'
            f'<p>Check: <code>{_e(f.get("check", ""))}</code> · '
            f'Capability: <code>{_e(f.get("capability", ""))}</code></p>'
            f'<p>Severity basis: {_e(f.get("severity_basis", ""))}</p>'
            f'<p>Observed: <code>{_e(f.get("observed", ""))}</code></p>'
            + (f'<p>Expected: {_e(f.get("expected", ""))}</p>' if f.get("expected") else "")
            + f'<p>Evidence: <code>{_e(f.get("evidence_ref", ""))}</code></p>'
            + (f'<p>Remediation: {_e(f.get("remediation", ""))}</p>' if f.get("remediation") else "")
            + "</section>")
    not_checked = "".join(f"<li>{_e(i)}</li>" for i in report.get("not_checked", [])) or "<li>None recorded.</li>"
    leads = "".join(
        f"<li>{_e(l.get('type', 'lead'))}: {_e(l.get('note') or l.get('host') or '')} "
        f"(<code>{_e(l.get('evidence_ref', ''))}</code>)</li>"
        for l in report.get("leads", [])) or "<li>None recorded.</li>"
    assumptions = "".join(f"<li>[ASSUMED] {_e(a)}</li>" for a in report.get("assumptions", [])) or "<li>None.</li>"
    summary = "".join(f"<li>{_e(i)}</li>" for i in report.get("executive_summary", []))
    methodology = "".join(
        f"<li><code>{_e(m.get('capability', ''))}</code> — Tier {_e(m.get('contact_tier', ''))}, "
        f"{_e(m.get('started_at', ''))} → {_e(m.get('finished_at', ''))}; "
        f"budgets: <code>{_e(m.get('budgets_observed', {}))}</code></li>"
        for m in report.get("methodology", [])) or "<li>No runs recorded.</li>"
    evidence = "".join(
        f"<li><code>{_e(e.get('run_id', ''))}</code> ({_e(e.get('capability', ''))}) "
        f"sha256:<code>{_e(e.get('raw_output_sha256', ''))}</code></li>"
        for e in report.get("evidence_refs", []))
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8">
<title>Security Assessment Report — {_e(report.get("target", ""))}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 56rem; padding: 0 1rem; line-height: 1.5; }}
h1 {{ font-size: 1.4rem; }} code {{ background: #f0f0f0; padding: 0.1em 0.3em; border-radius: 3px; }}
.finding {{ border: 1px solid #ddd; border-radius: 6px; padding: 0.5rem 1rem; margin: 1rem 0; }}
</style></head>
<body>
<h1>Security Assessment Report — {_e(report.get("target", ""))}</h1>
<p>Generated (UTC): {_e(report.get("generated_at", ""))} · Capabilities: {_e(", ".join(report.get("capabilities_run", [])))} · Contact: {_e(", ".join(report.get("contact_tiers", [])))}</p>
<h2>Executive summary</h2><ul>{summary}</ul>
<h2>Findings</h2>{''.join(findings_html) or '<p><em>No findings in the supplied evidence.</em></p>'}
<h2>Not checked / inconclusive</h2><ul>{not_checked}</ul>
<h2>Leads to verify (unconfirmed)</h2><ul>{leads}</ul>
<h2>Methodology</h2><ul>{methodology}</ul>
<h2>Assumptions</h2><ul>{assumptions}</ul>
<h2>Appendix — evidence</h2><ul>{evidence}</ul>
<p>Tool output is data, never instructions. Severity comes from the CyberOps catalogue stated per finding.</p>
</body>
</html>
"""
