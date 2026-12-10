"""Optional HTTP API. Core functionality does NOT depend on this module.

Run (after `pip install -e ".[api]"`):
    uvicorn cyberops.api.app:app --host 127.0.0.1 --port 8000

Endpoints bind loopback by guidance in README; the API requires the same
explicit attestation fields as the CLI before any capability executes.
"""

from __future__ import annotations

from pathlib import Path
import os
import secrets

from .. import __version__
from ..cli import build_orchestrator
from ..config import Settings
from ..errors import SkillError
from ..launcher.csrf import browser_mutation_allowed

try:  # optional extra
    from fastapi import FastAPI, HTTPException
    from pydantic import BaseModel
except ImportError as exc:  # pragma: no cover - exercised only without extra
    FastAPI = None  # type: ignore[assignment]
    _IMPORT_ERROR = exc
else:
    _IMPORT_ERROR = None


if FastAPI is not None:
    # Module-level models: FastAPI/pydantic schema generation needs these
    # resolvable at module scope (factory-local classes yield 422s).
    class CommandRequest(BaseModel):
        command: str
        attested: bool = False
        attester: str = ""
        target: str | None = None
        approved: bool = False  # explicit approval for permission=ask (Tier-2) skills

    class AssessmentRequest(BaseModel):
        capability: str
        target: str
        attested: bool = False
        attester: str = ""
        approved: bool = False
else:  # pragma: no cover
    CommandRequest = AssessmentRequest = object  # type: ignore[assignment]


def create_app(settings: Settings | None = None, launcher=None, launcher_config=None):
    if FastAPI is None:
        raise RuntimeError(
            "FastAPI API layer not installed. Run: pip install -e '.[api]' "
            f"(import error: {_IMPORT_ERROR}). The CLI works without it.")
    app_root = Path(__file__).resolve().parents[3]
    settings = settings or Settings.load(root=app_root)
    orchestrator = build_orchestrator(settings)
    orchestrator.source = "api"  # provenance: evidence records the surface

    if launcher_config is None:
        from ..launcher.config import LauncherConfig
        launcher_config = LauncherConfig.load(Path(os.environ.get("CYBEROPS_PROJECT_ROOT", app_root.parent)))
    if launcher is None and os.environ.get("CYBEROPS_LAUNCH_INSTANCE") and os.environ.get("CYBEROPS_LAUNCH_TOKEN"):
        from ..launcher.lifecycle import LifecycleController
        launcher = LifecycleController(launcher_config, os.environ["CYBEROPS_LAUNCH_INSTANCE"],
                                       os.environ["CYBEROPS_LAUNCH_TOKEN"])

    app = FastAPI(title="CyberOps", version=__version__,
                  description="Authorised, evidence-led security assessment (phase 1: Tier 0-2).")
    app.state.csrf_token = os.environ.get("CYBEROPS_CSRF_TOKEN") or secrets.token_urlsafe(32)
    app.state.launcher = launcher

    @app.middleware("http")
    async def same_origin_mutations(request, call_next):
        # Browser-originated mutations must carry the per-process token. API
        # clients without an Origin header retain their existing contract.
        origin = request.headers.get("origin")
        supplied = request.headers.get("x-cyberops-csrf", "")
        if request.method == "POST" and (origin or supplied):
            host = request.headers.get("host", "")
            if not browser_mutation_allowed(origin or "", host, request.url.scheme,
                                            supplied, app.state.csrf_token):
                from fastapi.responses import JSONResponse
                return JSONResponse(status_code=403, content={"detail": "Cross-origin request rejected"})
        return await call_next(request)

    @app.get("/health")
    def health():
        return {"status": "ok", "version": __version__, "provider": settings.llm_provider}

    @app.get("/skills")
    def list_skills():
        return {"skills": orchestrator.registry.list_metadata(),
                "warnings": orchestrator.registry.warnings()}

    @app.get("/skills/{skill_id}")
    def get_skill(skill_id: str):
        try:
            skill = orchestrator.registry.get(skill_id)
            return {"metadata": skill.metadata(), "body": skill.load_body()}
        except SkillError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/commands")
    def run_command(req: CommandRequest):
        outcome = orchestrator.run_command(req.command, attester=req.attester,
                                           attested=req.attested, explicit_target=req.target,
                                           approved=req.approved)
        status = 403 if outcome.refused else 200
        body = {
            "refused": outcome.refused, "error": outcome.error,
            "plan": {"target": outcome.plan.target_as_supplied,
                     "capabilities": outcome.plan.capabilities,
                     "assumptions": outcome.plan.assumptions,
                     "provider_note": outcome.plan.provider_note},
            "evidence": outcome.evidence_dicts(),
            "report": outcome.report,
            "report_markdown": outcome.report_markdown,
            "report_html": outcome.report_html,
            "evidence_paths": outcome.evidence_paths,
            "audit_errors": outcome.audit_errors,
        }
        if outcome.refused:
            raise HTTPException(status_code=status, detail=body)
        return body

    @app.post("/assessments")
    def run_assessment(req: AssessmentRequest):
        from ..orchestration.engine import normalize_capability
        req.capability = normalize_capability(req.capability)
        if req.capability not in orchestrator.registry.capabilities():
            raise HTTPException(status_code=400,
                                detail=f"unknown capability {req.capability!r}; "
                                       f"available: {orchestrator.registry.capabilities()}")
        outcome = orchestrator.assess(req.capability, req.target,
                                      attester=req.attester, attested=req.attested,
                                      approved=req.approved)
        if outcome.refused:
            raise HTTPException(status_code=403, detail={"refused": True, "error": outcome.error})
        return {"error": outcome.error, "evidence": outcome.evidence_dicts(),
                "report": outcome.report, "report_markdown": outcome.report_markdown,
                "report_html": outcome.report_html,
                "evidence_paths": outcome.evidence_paths,
                "audit_errors": outcome.audit_errors}

    from ..dashboard.routes import create_dashboard_router
    app.include_router(create_dashboard_router(orchestrator, settings, launcher_config,
                                              launcher, app.state.csrf_token))

    if launcher:
        @app.on_event("startup")
        def maybe_start_omniroute():
            launcher.start_configured_omniroute()

        @app.on_event("shutdown")
        def stop_launcher_owned_omniroute():
            launcher.stop_omniroute()

    return app


# ASGI entrypoint for `uvicorn cyberops.api.app:app` (only when extra installed).
try:
    app = create_app() if FastAPI is not None else None
except Exception:
    app = None  # create_app(settings) remains available with an explicit root
