"""Loopback lab demo harness (NOT the CLI path — read this first).

Serves an intentionally weak HTTPS site on 127.0.0.1:8443 and runs CyberOps'
real HTTP/TLS tools against it, writing the same evidence records, audit
entries, and reports the CLI would. macOS denies unprivileged binds on
port 443, and CyberOps phase 1 only allows port 443 — so this harness
constructs its target with port 8443 explicitly. On a host where you can
bind 443 (e.g. `sudo`), prefer the real CLI:

    cyberops --allow-private-lab run --capability http-security-analysis \
        --target localhost --attest --attester "Demo Owner" --approve-tier2

Usage:  PYTHONPATH=src python3 scripts/lab_demo.py
Output: data/evidence/<run_id>.json, data/demo/report.{json,md,html}
Loopback only. No external contact. The planted weaknesses (missing
headers, session cookie without flags, wildcard CORS + credentials,
banner) exist solely to demonstrate detection.
"""

from __future__ import annotations

import json
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

PORT = 8443


class WeakLabHandler(BaseHTTPRequestHandler):
    def _reply(self):
        body = b"<html>intentionally weak lab site</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "LabServer/1.0 (demo)")
        self.send_header("X-Powered-By", "LabPress/6.6 (demo)")
        self.send_header("Set-Cookie", "sessionid=lab-demo-cookie; Path=/")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_HEAD = _reply
    do_GET = _reply

    def log_message(self, *args):  # keep demo output clean
        pass


def main() -> int:
    from cyberops import __version__
    from cyberops.audit import AuditLog
    from cyberops.config import Settings
    from cyberops.evidence.store import EvidenceStore
    from cyberops.models import Authorisation, EvidenceRecord
    from cyberops.reporting.html_report import render_html
    from cyberops.reporting.report import build_report, render_markdown
    from cyberops.tools.http_security import HttpSecurityTool
    from cyberops.tools.tls_analysis import TlsAnalysisTool
    from cyberops.validation.target import ValidatedTarget

    settings = Settings.load(root=ROOT)
    settings.allow_private_lab_targets = True  # loopback lab only

    with tempfile.TemporaryDirectory() as tmp:
        cert, key = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key),
             "-out", str(cert), "-days", "30", "-nodes", "-subj", "/CN=localhost",
             "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
            capture_output=True, check=True)
        server = ThreadingHTTPServer(("127.0.0.1", PORT), WeakLabHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(cert), str(key))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            return _run_assessment(settings, server)
        finally:
            server.shutdown()


def _run_assessment(settings, server) -> int:
    from cyberops import __version__
    from cyberops.audit import AuditLog
    from cyberops.evidence.store import EvidenceStore
    from cyberops.models import Approval, Authorisation, EvidenceRecord
    from cyberops.reporting.html_report import render_html
    from cyberops.reporting.report import build_report, render_markdown
    from cyberops.tools.http_security import HttpSecurityTool
    from cyberops.tools.tls_analysis import TlsAnalysisTool
    from cyberops.validation.target import ValidatedTarget

    target = ValidatedTarget(
        as_supplied=f"localhost:{PORT}", hostname="localhost", is_ip_literal=False,
        port=PORT, path="/", had_trailing_dot=False, had_punycode=False,
        scheme_supplied="https")
    resolver = lambda h, p: ["127.0.0.1"]  # noqa: E731 - demo harness
    auth = Authorisation(target_as_supplied="localhost (loopback lab demo)",
                         attester="Demo Owner")
    approval = Approval(approved_by="Demo Owner",
                        capabilities=["http-security-analysis", "tls-security-analysis"])
    store = EvidenceStore(settings.evidence_path())
    audit = AuditLog(settings.audit_path(), settings.redaction_terms)
    records = []
    for tool, capability, tier in (
            (HttpSecurityTool(settings, resolver=resolver), "http-security-analysis", 2),
            (TlsAnalysisTool(settings), "tls-security-analysis", 2)):
        record = EvidenceRecord.start(
            capability, "localhost (loopback lab demo)", tier, auth,
            {"name": tool.name, "capability": capability, "cyberops_version": __version__,
             "python": sys.version.split()[0], "openssl": ssl.OPENSSL_VERSION},
            approval=approval, provenance={"source": "lab_demo_harness",
                                           "provider": settings.llm_provider})
        produced = tool.run(target, ["127.0.0.1"])
        record.finish(produced["result"], findings=produced["findings"],
                      arguments=produced["arguments"], resolved=produced["resolved"],
                      target_validated=f"https://localhost:{PORT}/",
                      redact_terms=settings.redaction_terms)
        path = store.save(record)
        audit.record("capability_run", capability=capability, target="localhost",
                     run_id=record.run_id, contact_tier=tier, attester=auth.attester)
        records.append(record.to_dict())
        print(f"{capability}: evidence -> {path} "
              f"({len(produced['findings'])} findings)")

    report = build_report(records, target=f"https://localhost:{PORT}/ (loopback lab demo)",
                          assumptions=["Lab harness port 8443 used because macOS denies "
                                       "unprivileged binds on 443; see scripts/lab_demo.py"])
    out_dir = ROOT / "data" / "demo"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True))
    (out_dir / "report.md").write_text(render_markdown(report))
    (out_dir / "report.html").write_text(render_html(report))
    print(f"reports -> {out_dir}/report.{{json,md,html}}")
    print("executive summary:")
    for line in report["executive_summary"]:
        print(f"  - {line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
