"""Local dashboard routes. Assessment requests always use the core orchestrator."""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Literal
import urllib.error
import urllib.request

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from ..evidence.store import EvidenceStore
from ..errors import ValidationError
from ..launcher.config import validate_loopback_url
from ..providers.omniroute import OmniRouteProvider
from ..reporting.html_report import render_html
from ..reporting.report import build_report, render_markdown


class AssessmentRequest(BaseModel):
    capability: str
    target: str
    attested: bool = False
    attester: str = ""
    approved: bool = False


class ProviderSettings(BaseModel):
    provider: str
    auto_start_omniroute: bool = False
    omniroute_base_url: str = "http://127.0.0.1:20128/v1"


class ReportRequest(BaseModel):
    run_id: str
    format: Literal["markdown", "html"] = "markdown"


def create_dashboard_router(orchestrator, settings, config, lifecycle, csrf_token: str) -> APIRouter:
    router = APIRouter()

    @router.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard():
        page = (Path(__file__).parent / "index.html").read_text(encoding="utf-8")
        return HTMLResponse(page.replace("__CYBEROPS_CSRF__", csrf_token))

    @router.get("/api/dashboard/status")
    def dashboard_status():
        service = lifecycle.public_status() if lifecycle else {
            "server": "healthy", "process_started_by_launcher": False,
            "docker": {"installed": False, "running": False, "detail": "Not managed by run.py"},
            "omniroute": {"healthy": False, "started_by_launcher": False, "detail": "Not managed by run.py"},
        }
        active_provider = getattr(orchestrator.provider, "name", "mock")
        return {
            "version": __import__("cyberops").__version__,
            "api": "healthy",
            "provider": {"selected": settings.llm_provider, "active": active_provider,
                         "model_configured": bool(settings.llm_model),
                         "key_configured": bool(settings.llm_api_key),
                         "inference": "not_checked"},
            "service": service,
            "evidence_count": len(EvidenceStore(settings.evidence_path()).list_paths()),
        }

    @router.get("/api/dashboard/skills")
    def dashboard_skills():
        return {"skills": [x for x in orchestrator.registry.list_metadata()
                            if x.get("id") not in ("security-reporting", "cvss-scoring-advisory")],
                "scope": "One explicitly supplied target. Tier 2 requires attestation and separate approval."}

    @router.post("/api/dashboard/assessments")
    def dashboard_assess(req: AssessmentRequest):
        if req.capability not in orchestrator.registry.capabilities():
            raise HTTPException(status_code=400, detail="Unsupported assessment capability")
        outcome = orchestrator.assess(req.capability, req.target, attester=req.attester,
                                      attested=req.attested, approved=req.approved)
        body = {"refused": outcome.refused, "error": outcome.error,
                "report": outcome.report,
                "run_ids": [record.run_id for record in outcome.records],
                "audit_errors": outcome.audit_errors}
        if outcome.refused:
            raise HTTPException(status_code=403, detail=body)
        return body

    @router.get("/api/dashboard/evidence")
    def evidence():
        store = EvidenceStore(settings.evidence_path())
        rows = []
        for path in store.list_paths()[-100:]:
            run_id = path.stem
            try:
                record = store.load(run_id)
                rows.append({"run_id": run_id, "capability": record.get("capability"),
                             "target": record.get("target_validated") or record.get("target_as_supplied"),
                             "finished_at": record.get("finished_at"),
                             "valid": store.verify_run(run_id),
                             "findings": [{k: f.get(k, "") for k in
                                           ("check", "title", "severity", "severity_basis", "observed", "expected", "remediation", "evidence_ref")}
                                          for f in record.get("findings", [])[:100] if isinstance(f, dict)],
                             "not_checked": record.get("result", {}).get("not_checked", [])[:50]})
            except Exception:
                rows.append({"run_id": run_id, "valid": False, "error": "Record could not be loaded safely"})
        return {"runs": list(reversed(rows))}

    @router.post("/api/dashboard/report")
    def dashboard_report(req: ReportRequest):
        store = EvidenceStore(settings.evidence_path())
        try:
            record = store.load(req.run_id)
        except (OSError, ValueError, ValidationError):
            raise HTTPException(status_code=404, detail="Evidence run was not found") from None
        if not store.verify_run(req.run_id):
            raise HTTPException(status_code=409, detail="Evidence integrity verification failed; report was not generated")
        target = record.get("target_validated") or record.get("target_as_supplied", "")
        report = build_report([record], target=target)
        if req.format == "html":
            content, content_type = render_html(report), "text/html"
        else:
            content, content_type = render_markdown(report), "text/markdown"
        return {"run_id": req.run_id, "format": req.format,
                "filename": f"cyberops-report-{req.run_id}.{ 'html' if req.format == 'html' else 'md'}",
                "content_type": content_type, "content": content}

    @router.get("/api/dashboard/audit")
    def audit():
        path = settings.audit_path()
        if not path.is_file():
            return {"events": []}
        events = []
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[-100:]:
                try:
                    item = json.loads(line)
                    events.append({k: item.get(k) for k in ("ts", "event", "run_id", "capability", "target", "reason") if k in item})
                except ValueError:
                    continue
        except OSError:
            raise HTTPException(status_code=500, detail="Audit log could not be read")
        return {"events": list(reversed(events))}

    @router.get("/api/dashboard/settings")
    def read_settings():
        return {"launcher": config.public_dict(), "assessment": {
            "http_timeout_seconds": settings.http_timeout_seconds,
            "dns_timeout_seconds": settings.dns_timeout_seconds,
            "tls_handshake_budget": settings.tls_handshake_budget,
            "ct_max_names": settings.ct_max_names,
            "private_lab_enabled": settings.allow_private_lab_targets,
            "evidence_retention_days": settings.evidence_retention_days,
        }}

    @router.post("/api/dashboard/settings")
    def save_settings(req: ProviderSettings):
        if req.provider not in ("mock", "omniroute"):
            raise HTTPException(status_code=400, detail="Provider must be mock or omniroute")
        try:
            validate_loopback_url(req.omniroute_base_url, "omniroute_base_url")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        file = config.root / "cyberops.json"
        current = json.loads(file.read_text(encoding="utf-8")) if file.exists() else {}
        current.update({"provider": req.provider, "auto_start_omniroute": req.auto_start_omniroute,
                        "omniroute_base_url": req.omniroute_base_url})
        tmp = file.with_suffix(".tmp")
        tmp.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
        tmp.replace(file)
        return {"saved": True, "restart_required": True,
                "detail": "Provider settings saved. Restart CyberOps to apply them."}

    @router.post("/api/dashboard/provider-check")
    def provider_check():
        if settings.llm_provider != "omniroute":
            return {"gateway": {"available": False, "detail": "OmniRoute is not selected; no request was sent"},
                    "inference": {"available": False, "detail": "Select OmniRoute to test model inference"}}
        try:
            request = urllib.request.Request(config.omniroute_health_url,
                                             headers={"Accept": "application/json"})
            with urllib.request.urlopen(request, timeout=2) as response:
                body = response.read(32769)
                healthy = 200 <= response.status < 300 and len(body) <= 32768
            health = {"available": healthy,
                      "detail": "OmniRoute health endpoint responding" if healthy else
                                "OmniRoute health endpoint returned an invalid response"}
        except (OSError, urllib.error.URLError, TimeoutError) as exc:
            health = {"available": False,
                      "detail": f"OmniRoute health unavailable ({type(exc).__name__})"}
        if not health["available"]:
            return {"gateway": health, "inference": {"available": False, "detail": "Gateway unavailable"}}
        try:
            provider = OmniRouteProvider(settings)
            models = provider.connect_and_verify()
            return {"gateway": health, "inference": {
                "available": True,
                "model": provider.model,
                "served_model": provider.last_served_model,
                "routing_combo": provider.is_routing_combo,
                "free_tier_alias": provider.is_free_tier_alias,
                "models_advertised": len(models),
                "detail": "Authenticated model discovery and tool-call canary succeeded",
            }}
        except Exception as exc:
            # Never return request objects, exception text, URLs with credentials, or environment values.
            return {"gateway": health, "inference": {"available": False, "detail": f"Model request failed ({type(exc).__name__}); check model configuration and server logs"}}

    if lifecycle:
        @router.get("/api/launcher/status")
        def launcher_status():
            return lifecycle.public_status()

        @router.post("/api/launcher/omniroute/start")
        def start_omniroute():
            try:
                return lifecycle.start_omniroute()
            except Exception as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc

        @router.post("/api/launcher/omniroute/stop")
        def stop_omniroute(confirm: bool = False):
            if not confirm:
                raise HTTPException(status_code=400, detail="Confirmation is required to stop OmniRoute")
            try:
                return lifecycle.stop_omniroute()
            except Exception as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc

        @router.post("/api/launcher/stop")
        def stop_cyberops(request: Request, x_cyberops_launcher: str = Header(default="")):
            browser_request = (request.headers.get("origin") and
                               secrets.compare_digest(request.headers.get("x-cyberops-csrf", ""), csrf_token))
            if not browser_request and not lifecycle.owns_token(x_cyberops_launcher):
                raise HTTPException(status_code=403, detail="Launcher ownership token is invalid")
            return lifecycle.stop_server()

    return router
