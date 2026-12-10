"""CyberOps CLI.

    cyberops skills
    cyberops plan "Inspect the HTTP security headers of example.com"
    cyberops run "Analyse the TLS configuration of example.com" \
        --attest --attester "Your Name"
    cyberops run --capability passive-recon --target example.com \
        --attest --attester "Your Name" --out report.md
    cyberops report --target example.com

`plan` makes zero network contact. `run` requires the explicit attestation
pair before any tool executes. `--allow-private-lab` is the explicit lab
opt-in for loopback/private targets (local test servers only).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import Settings
from .errors import CyberOpsError
from .orchestration.engine import Orchestrator
from .providers.mock import MockProvider
from .skills.registry import SkillRegistry


def build_orchestrator(settings: Settings) -> Orchestrator:
    registry = SkillRegistry(settings.skills_path())
    registry.discover()
    provider = MockProvider()
    if settings.llm_provider == "omniroute":
        from .providers.omniroute import OmniRouteProvider
        try:
            provider = OmniRouteProvider(settings)  # type: ignore[assignment]
        except CyberOpsError as exc:
            print(f"warning: OmniRoute provider unavailable ({exc}); using mock", file=sys.stderr)
    return Orchestrator(settings, registry, provider=provider, source="cli")  # type: ignore[arg-type]


def _load_settings(args) -> Settings:
    settings = Settings.load(root=Path.cwd())
    if getattr(args, "allow_private_lab", False):
        settings.allow_private_lab_targets = True
    return settings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cyberops", description=__doc__.splitlines()[0])
    parser.add_argument("--allow-private-lab", action="store_true",
                        help="allow loopback/private lab targets (local test servers only)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_skills = sub.add_parser("skills", help="list discovered skills (metadata only)")
    p_skills.add_argument("--json", action="store_true")

    p_plan = sub.add_parser("plan", help="dry-run: parse a command, make no contact")
    p_plan.add_argument("text")
    p_plan.add_argument("--target")

    p_run = sub.add_parser("run", help="execute a plan (attestation required)")
    p_run.add_argument("text", nargs="?", help="natural-language command")
    p_run.add_argument("--capability", help="direct capability instead of a command")
    p_run.add_argument("--target", help="direct target (with --capability)")
    p_run.add_argument("--attest", action="store_true",
                       help="attest: I own this target or hold written authorisation")
    p_run.add_argument("--attester", default="", help="your name/identity for the audit record")
    p_run.add_argument("--approve-tier2", action="store_true",
                       help="approve Tier-2 (permission=ask) skills: http/tls contact with this target")
    p_run.add_argument("--out", help="write Markdown report to this path")
    p_run.add_argument("--html", help="write HTML report to this path")
    p_run.add_argument("--json", action="store_true", help="print JSON outcome instead of Markdown")

    p_rep = sub.add_parser("report", help="build a report from existing evidence for a target")
    p_rep.add_argument("--target", required=True)
    p_rep.add_argument("--out")
    p_rep.add_argument("--html", help="write HTML report to this path")
    p_rep.add_argument("--json", action="store_true")

    p_prune = sub.add_parser("prune", help="evidence retention: list (dry-run) or delete (--apply) old evidence")
    p_prune.add_argument("--days", type=int, default=None,
                         help="retention window in days (default: configs/default.json)")
    p_prune.add_argument("--apply", action="store_true", help="actually delete (default is dry-run)")

    from .tools.cvss_advisory import ALLOWED as _CVSS_ALLOWED
    p_cvss = sub.add_parser("cvss", help="CVSS v4.0 vector advisory (offline; never computes a numeric score)")
    for _metric, _values in _CVSS_ALLOWED.items():
        p_cvss.add_argument(f"--{_metric.lower()}", required=True, choices=sorted(_values),
                            help=f"base metric {_metric}")
    p_cvss.add_argument("--description", required=True,
                        help="exploitable weakness: attacker capability -> impact (operator-attested)")
    p_cvss.add_argument("--assume", action="append", default=[],
                        help="metric name whose value is assumed (repeatable; recorded as [ASSUMED])")
    p_cvss.add_argument("--attester", default="", help="your name/identity for the evidence record")
    p_cvss.add_argument("--json", action="store_true")

    p_verify = sub.add_parser("verify", help="verify a stored evidence record's integrity hash")
    p_verify.add_argument("run_id")

    # Honour --allow-private-lab in any position (before or after subcommand).
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    lab_flag = "--allow-private-lab" in raw_argv
    parse_argv = [t for t in raw_argv if t != "--allow-private-lab"]
    args = parser.parse_args(parse_argv)
    args.allow_private_lab = bool(getattr(args, "allow_private_lab", False) or lab_flag)

    try:
        settings = _load_settings(args)
        if args.command == "prune":
            from .evidence.store import EvidenceStore
            days = args.days if args.days is not None else settings.evidence_retention_days
            if days <= 0:
                print("retention disabled (evidence_retention_days=0); nothing to prune. "
                      "Set --days N or configs/default.json to enable.")
                return 0
            store = EvidenceStore(settings.evidence_path())
            doomed = store.prune_older_than(days, apply=args.apply)
            verb = "removed" if args.apply else "would remove (dry-run; pass --apply)"
            for path in doomed:
                print(f"{verb}: {path}")
            print(f"{len(doomed)} evidence file(s) older than {days} day(s) {verb}.")
            return 0
        if args.command == "verify":
            from .evidence.store import EvidenceStore
            store = EvidenceStore(settings.evidence_path())
            ok = store.verify_run(args.run_id)
            print(f"{args.run_id}: {'VALID' if ok else 'INVALID — hash mismatch (record was modified)'}")
            return 0 if ok else 1
        if args.command == "cvss":
            from .audit import AuditLog
            from .evidence.store import EvidenceStore
            from .models import Authorisation, EvidenceRecord
            from .tools.cvss_advisory import ORDER, build_vector
            metrics = {k: getattr(args, k.lower()) for k in ORDER}
            result = build_vector(metrics, args.description, assumed=args.assume)
            auth = Authorisation(target_as_supplied="cvss-advisory (offline)",
                                 attester=args.attester or "unspecified")
            from . import __version__ as _ver
            record = EvidenceRecord.start(
                "cvss-scoring-advisory", "cvss-advisory (offline)", 0, auth,
                {"name": "cvss-advisory", "cyberops_version": _ver},
                provenance={"source": "cli", "provider": settings.llm_provider})
            record.finish(result, arguments=[result["vector"]],
                          redact_terms=settings.redaction_terms)
            store = EvidenceStore(settings.evidence_path())
            path = store.save(record)
            AuditLog(settings.audit_path(), settings.redaction_terms).record(
                "cvss_vector_built", run_id=record.run_id, vector=result["vector"])
            if args.json:
                print(json.dumps({"result": result, "evidence_path": str(path),
                                  "run_id": record.run_id}, indent=2, sort_keys=True))
            else:
                for key in ORDER:
                    flag = " [ASSUMED]" if key in result["assumed_metrics"] else ""
                    print(f"{key}: {result['metrics'][key]}{flag}")
                print(f"Vector: {result['vector']}")
                print(f"FIRST calculator (official numeric score): {result['calculator_url']}")
                print("No numeric score is computed by CyberOps — use the FIRST calculator above.")
                print(f"Evidence: {path}", file=sys.stderr)
            return 0
        if args.command == "skills":
            registry = SkillRegistry(settings.skills_path())
            skills = registry.discover()
            if args.json:
                print(json.dumps(registry.list_metadata(), indent=2))
            else:
                for s in skills:
                    print(f"{s.id:28s} tier={s.manifest.contact_tier} perm={s.manifest.permission:5s} "
                          f"tool={s.manifest.tool or '-':22s} {s.name}")
                for w in registry.warnings():
                    print(f"warning: {w}", file=sys.stderr)
            return 0

        orchestrator = build_orchestrator(settings)

        if args.command == "plan":
            plan = orchestrator.plan_command(args.text, explicit_target=args.target)
            print(json.dumps({
                "target_as_supplied": plan.target_as_supplied, "hostname": plan.hostname,
                "capabilities": plan.capabilities, "requires_attestation": plan.requires_attestation,
                "refusal": plan.refusal, "clarification": plan.clarification,
                "assumptions": plan.assumptions, "provider_note": plan.provider_note,
                "actionable": plan.actionable,
            }, indent=2))
            return 2 if plan.refusal or plan.clarification else 0

        if args.command == "report":
            outcome = orchestrator.run_command(
                f"Generate a security assessment report for {args.target}",
                attester="local-user", attested=True)
            return _emit(outcome, args)

        # run
        if args.capability:
            if not args.target:
                print("error: --capability requires --target", file=sys.stderr)
                return 1
            outcome = orchestrator.assess(args.capability, args.target,
                                          attester=args.attester, attested=args.attest,
                                          approved=args.approve_tier2)
        else:
            text = args.text or ""
            if not text:
                print("error: provide a command or --capability/--target", file=sys.stderr)
                return 1
            outcome = orchestrator.run_command(text, attester=args.attester, attested=args.attest,
                                               approved=args.approve_tier2)
        return _emit(outcome, args)
    except CyberOpsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # never dump a bare traceback on the user; stay fail-visible
        print(f"error: unexpected failure: {exc}", file=sys.stderr)
        return 1


def _emit(outcome, args) -> int:
    if outcome.refused:
        print(f"REFUSED: {outcome.error}", file=sys.stderr)
        return 2
    if outcome.error and not outcome.records and outcome.report is None:
        print(f"error: {outcome.error}", file=sys.stderr)
        return 1
    if getattr(args, "out", None):
        Path(args.out).write_text(outcome.report_markdown, encoding="utf-8")
    if getattr(args, "html", None):
        Path(args.html).write_text(outcome.report_html, encoding="utf-8")
    if getattr(args, "json", False):
        payload = {
            "plan": {"target_as_supplied": outcome.plan.target_as_supplied,
                     "capabilities": outcome.plan.capabilities,
                     "assumptions": outcome.plan.assumptions,
                     "provider_note": outcome.plan.provider_note},
            "evidence": outcome.evidence_dicts(),
            "report": outcome.report,
            "error": outcome.error,
            "evidence_paths": outcome.evidence_paths,
            "audit_errors": outcome.audit_errors,
        }
        print(json.dumps(payload, indent=2, default=str, sort_keys=True))
    else:
        print(outcome.report_markdown)
        if outcome.error:
            print(f"note: {outcome.error}", file=sys.stderr)
    # Execution summary (stderr keeps stdout clean for --out/pipe use).
    findings = (outcome.report or {}).get("findings", [])
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[str(f.get("severity", "?"))] = by_sev.get(str(f.get("severity", "?")), 0) + 1
    print(f"summary: {len(outcome.records)} run(s), {len(findings)} finding(s) {by_sev or ''}; "
          f"evidence: {', '.join(outcome.evidence_paths) or '(none written)'}", file=sys.stderr)
    if outcome.audit_errors:
        print(f"warning: audit log write failed for event(s): {', '.join(outcome.audit_errors)}",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
