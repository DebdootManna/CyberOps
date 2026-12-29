"""Interactive entry point for the bounded OmniRoute website assessment agent."""

from __future__ import annotations

import argparse
import ipaddress
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from ..config import Settings
from ..errors import CyberOpsError, ProviderError, ValidationError
from ..launcher.config import LauncherConfig
from ..launcher.lifecycle import LifecycleController, LifecycleError
from ..models import ATTESTATION_STATEMENT
from ..providers.omniroute import OmniRouteProvider
from ..skills.registry import SkillRegistry
from .core import AssessmentAgent, ProgressEvent, _render_progress_event, tool_schemas
from .webtools import AgentBudget


APP_ROOT = Path(__file__).resolve().parents[3]
PROJECT_ROOT = APP_ROOT.parent


def ensure_omniroute(progress=print) -> None:
    """Use the existing Compose deployment; never replace unhealthy containers."""
    config = LauncherConfig.load(PROJECT_ROOT)
    controller = LifecycleController(config, "cyberops-agent", "", record_state=False)
    docker = controller.docker_status()
    progress(f"Docker Engine: {'ready' if docker['running'] else 'not ready'} ({docker['detail']}).")
    if not docker["running"]:
        raise ProviderError("Docker Engine must be running before CyberOps can use its OmniRoute deployment")
    status = controller.compose_status()
    if status.get("healthy"):
        progress("Existing OmniRoute Compose service is healthy; leaving its containers unchanged.")
        return
    if status.get("containers_present"):
        raise ProviderError("OmniRoute containers exist but the health endpoint is unavailable; left unchanged")
    if not shutil.which("docker"):
        raise ProviderError("Docker CLI is unavailable; cannot start the OmniRoute Compose deployment")
    progress("Starting the existing OmniRoute Compose deployment.")
    try:
        controller._validate_compose()
        result = controller._compose("up", "-d", timeout=120)
    except (LifecycleError, OSError, subprocess.TimeoutExpired):
        raise ProviderError("OmniRoute Compose startup could not be completed safely") from None
    if result.returncode:
        raise ProviderError("OmniRoute Compose startup failed; inspect Docker Compose status")
    deadline = time.monotonic() + config.startup_timeout_seconds
    while time.monotonic() < deadline:
        health = controller.omniroute_health()
        if health["available"]:
            progress("OmniRoute health check passed.")
            return
        time.sleep(1)
    raise ProviderError("OmniRoute did not become healthy before the startup timeout")


def _announce_provider(provider: OmniRouteProvider, models: list[dict]) -> None:
    """Report readiness facts, including the limits of combo routing."""
    print(f"OmniRoute authenticated; selected model {provider.model} passed tool-call verification "
          f"({len(models)} models advertised).")
    if provider.is_routing_combo:
        tier_note = " (free-tier alias)" if getattr(provider, "is_free_tier_alias", False) else ""
        print(f"Note: this model is an OmniRoute routing combo{tier_note}; each request may be served by a "
              "different upstream model, so readiness does not guarantee later inference.")
    if provider.last_served_model:
        print(f"Readiness probe was served by: {provider.last_served_model}.")


def _report_exit_code(report: dict, announce=print) -> int:
    """COV-01-R1: exit 0 only when the agent loop finished AND the required
    coverage was achieved. `agent_completed` alone (loop finished) must not
    be reported as unconditional success for a partial assessment, and
    provider/audit failures never succeed."""
    agent_completed = bool((report.get("executive_summary") or {}).get("agent_completed"))
    coverage_completed = bool((report.get("completion") or {}).get("coverage_completed"))
    if agent_completed and coverage_completed:
        announce("Assessment complete (coverage satisfied).")
        return 0
    if agent_completed:
        announce("Assessment finished but coverage is incomplete (partial assessment).")
    else:
        announce("Assessment incomplete.")
    return 1


def _mode_budget(mode: str, args) -> AgentBudget:
    presets = {
        "quick": dict(max_iterations=7, max_http_requests=20, max_crawl_depth=1, max_pages=8,
                      max_duration_seconds=90),
        "standard": dict(max_iterations=12, max_http_requests=50, max_crawl_depth=3, max_pages=25,
                         max_duration_seconds=180),
        "comprehensive": dict(max_iterations=20, max_http_requests=100, max_crawl_depth=4, max_pages=50,
                              max_duration_seconds=300),
    }
    values = presets[mode]
    for field, arg_name in (("max_iterations", "max_iterations"), ("max_http_requests", "max_requests"),
                            ("max_crawl_depth", "max_depth"), ("max_pages", "max_pages"),
                            ("request_timeout_seconds", "timeout"), ("max_response_bytes", "max_response_bytes"),
                            ("max_duration_seconds", "max_duration")):
        value = getattr(args, arg_name, None)
        if value is not None:
            values[field] = value
    return AgentBudget(**values).clamp()


def _interactive(args) -> tuple[str, list[str], str, str, bool]:
    target_url = args.target or input("Target URL (HTTP or HTTPS): ").strip()
    if not target_url:
        raise ValidationError("target URL is required")
    try:
        host = urlsplit(target_url).hostname or ""
    except ValueError:
        host = ""
    if not host:
        raise ValidationError("target URL must include a hostname")
    scope_text = args.scope
    if scope_text is None:
        scope_text = input("Exact authorized host scope (comma separated; no wildcards): ").strip()
    scope = [part.strip() for part in scope_text.split(",") if part.strip()]
    if not scope:
        raise ValidationError("provide the exact authorized host scope explicitly")
    mode = args.mode
    if mode is None:
        mode = input("Assessment mode [quick/standard/comprehensive] (standard): ").strip().lower() or "standard"
    if mode not in ("quick", "standard", "comprehensive"):
        raise ValidationError("mode must be quick, standard, or comprehensive")
    if args.attest:
        attester = args.attester or input("Attester name: ").strip()
        attested = bool(attester)
    else:
        print(f"Authorization statement: {ATTESTATION_STATEMENT}")
        answer = input("Type YES if this scope is yours or you have written authorization: ").strip()
        attested = answer == "YES"
        attester = args.attester or input("Attester name: ").strip() if attested else ""
    if not attested or not attester:
        raise ValidationError("explicit authorization and a named attester are required")
    private = bool(args.allow_private_lab)
    try:
        literal = ipaddress.ip_address(host)
        private = private or literal.is_loopback
    except ValueError:
        private = private or host.lower() == "localhost"
    if private and not args.allow_private_lab:
        answer = input("Allow this loopback-only local lab target? Type YES: ").strip()
        private = answer == "YES"
    return target_url, scope, mode, attester, private


def _is_tty() -> bool:
    """Check if stdout is a terminal (for progress rendering)."""
    import os
    return sys.stdout.isatty()


def render_progress_sink(event: ProgressEvent) -> None:
    """Render a structured progress event to stdout in a readable format.

    Best-effort: if stdout is not a terminal, still emit a compact line;
    never raise so the assessment loop never blocks or alters behaviour.
    """
    try:
        line = _render_progress_event(event)
    except Exception:
        line = f"[PROGRESS] {event.name}: {event.detail}" if event.detail else f"[PROGRESS] {event.name}"
    if _is_tty():
        # On a real terminal, print with a carriage return for in-place updates.
        # On non-TTY (piped/redirected), print a regular line so output is
        # machine-readable and not dominated by \r sequences.
        print(f"\r{line}", end="", flush=True)
    else:
        print(line, flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cyberops", description="Run the bounded OmniRoute web assessment agent.")
    parser.add_argument("--target", help="target URL (interactive prompt if omitted)")
    parser.add_argument("--scope", help="exact authorized host names, comma separated")
    parser.add_argument("--mode", choices=("quick", "standard", "comprehensive"))
    parser.add_argument("--attest", action="store_true", help="confirm authorization explicitly on the command line")
    parser.add_argument("--attester", default="", help="name recorded with the authorization attestation")
    parser.add_argument("--allow-private-lab", action="store_true",
                        help="permit loopback targets only; intended for the included local lab")
    parser.add_argument("--lab", action="store_true", help="start the intentionally weak loopback demo and assess it")
    parser.add_argument("--model", default="", help="override OMNIROUTE_MODEL for this run (e.g. auto/coding:free)")
    parser.add_argument("--max-iterations", type=int)
    parser.add_argument("--max-requests", type=int)
    parser.add_argument("--max-depth", type=int)
    parser.add_argument("--max-pages", type=int)
    parser.add_argument("--timeout", type=float)
    parser.add_argument("--max-response-bytes", type=int)
    parser.add_argument("--max-duration", type=int)
    args = parser.parse_args(argv)
    try:
        if args.lab:
            if any((args.target, args.scope, args.attest, args.attester, args.allow_private_lab)):
                raise ValidationError("--lab supplies its own loopback-only target and authorization")
            from .lab import LabServer
            settings = Settings.load(root=APP_ROOT)
            if args.model:
                settings.llm_model = args.model.strip()
            provider = OmniRouteProvider(settings)
            budget = _mode_budget(args.mode or "standard", args)
            ensure_omniroute()
            models = provider.connect_and_verify(planning_tools=tool_schemas())
            _announce_provider(provider, models)
            registry = SkillRegistry(settings.skills_path())
            registry.discover()
            with LabServer() as lab:
                print("Running the included vulnerable site on loopback only.")
                budget.started_monotonic = time.monotonic()
                sink = render_progress_sink
                agent = AssessmentAgent(settings, registry, provider,
                                        budget=budget,
                                        provider_verified=True,
                                        event_sink=sink)
                report = agent.run(lab.url, ["127.0.0.1"], mode=args.mode or "standard",
                                   attester="CyberOps included loopback lab",
                                   attested=True, allow_private_lab=True)
                print(f"Lab POST requests observed: {lab.post_requests}")
        else:
            target_url, scope, mode, attester, private = _interactive(args)
            settings = Settings.load(root=APP_ROOT)
            if args.model:
                settings.llm_model = args.model.strip()
            provider = OmniRouteProvider(settings)
            budget = _mode_budget(mode, args)
            ensure_omniroute()
            models = provider.connect_and_verify(planning_tools=tool_schemas())
            _announce_provider(provider, models)
            registry = SkillRegistry(settings.skills_path())
            registry.discover()
            sink = render_progress_sink
            agent = AssessmentAgent(settings, registry, provider,
                                    budget=budget, provider_verified=True,
                                    event_sink=sink)
            budget.started_monotonic = time.monotonic()
            report = agent.run(target_url, scope, mode=mode, attester=attester,
                               attested=True, allow_private_lab=private)
        print(f"Findings: {report['executive_summary']['findings_total']}; "
              f"pages: {report['coverage']['pages_fetched']}; "
              f"HTTP requests: {report['coverage']['http_requests_used']}; "
              f"model iterations: {report['coverage']['agent_iterations']}")
        completion = report.get("completion") or {}
        print(f"Coverage: {completion.get('coverage_status', 'unknown')} "
              f"(coverage_completed={completion.get('coverage_completed')}); "
              f"completion reason: {completion.get('reason', 'unknown')}")
        print("Reports:")
        for kind, path in report["report_paths"].items():
            print(f"  {kind}: {path}")
        return _report_exit_code(report, print)
    except (CyberOpsError, LifecycleError, OSError, RuntimeError, EOFError) as exc:
        print(f"CyberOps could not start the assessment: {sanitize(str(exc))}", file=sys.stderr)
        return 1


def sanitize(value: object) -> str:
    from ..sanitize import sanitize_text
    return sanitize_text(value, 512)


if __name__ == "__main__":
    raise SystemExit(main())
