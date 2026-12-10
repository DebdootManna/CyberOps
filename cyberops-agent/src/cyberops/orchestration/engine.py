"""Orchestrator: the policy gate between a plan and any tool contact.

Invariants enforced here (not in prose):
- attestation (attested=True + named attester) is required before ANY run;
- capability tier must be <= 2 in phase 1 (Tier 3 tools are not registered);
- targets are validated + resolved-checked before tools run;
- provider suggestions can narrow, never widen, the deterministic plan;
- every run and every refusal is audit-logged; every tool run saves evidence.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import ssl as _ssl
import sys as _sys

from .. import __version__
from ..audit import AuditLog
from ..config import Settings
from ..errors import AuthorisationError, ProviderError, ToolError, ValidationError
from ..evidence.store import EvidenceStore
from ..models import Approval, Authorisation, EvidenceRecord, utcnow_iso
from ..providers.base import LLMProvider
from ..reporting.html_report import render_html
from ..reporting.report import build_report, render_markdown
from ..sanitize import sanitize_text
from ..skills.execution import resolve_skill
from ..skills.registry import SkillRegistry
from ..tools.executor import ToolExecutor
from ..validation.target import parse_target, resolve_and_check
from .router import Plan, Router

# Friendly aliases from the original brief -> canonical skill/capability ids.
CAPABILITY_ALIASES = {
    "web-recon": "passive-recon",
    "http-security": "http-security-analysis",
    "tls-analysis": "tls-security-analysis",
}


def normalize_capability(capability: str) -> str:
    return CAPABILITY_ALIASES.get(capability, capability)


@dataclass
class RunOutcome:
    plan: Plan
    records: list[EvidenceRecord] = field(default_factory=list)
    report: dict | None = None
    report_markdown: str = ""
    report_html: str = ""
    refused: bool = False
    error: str = ""
    evidence_paths: list[str] = field(default_factory=list)
    audit_errors: list[str] = field(default_factory=list)

    def evidence_dicts(self) -> list[dict]:
        return [r.to_dict() for r in self.records]


class Orchestrator:
    def __init__(self, settings: Settings, registry: SkillRegistry,
                 provider: LLMProvider | None = None,
                 executor: ToolExecutor | None = None,
                 tools_override: dict | None = None,
                 router: Router | None = None,
                 source: str = "local"):
        self.settings = settings
        self.registry = registry
        self.provider = provider
        self.executor = executor or ToolExecutor()
        if "dig" not in self.executor.registered:
            try:
                self.executor.register_binary("dig", "dig", version_args=("-v",))
            except ToolError:
                pass  # socket fallback in passive-recon; noted in evidence
        self.router = router or Router(registry)
        self.store = EvidenceStore(settings.evidence_path())
        self.audit = AuditLog(settings.audit_path(),
                              redaction_terms=settings.redaction_terms)
        self.tools_override = tools_override or {}
        self.source = sanitize_text(source, 32) or "local"
        self._audit_errors: list[str] = []

    def _audit(self, event: str, **fields) -> bool:
        if not self.audit.record(event, **fields):
            self._audit_errors.append(event)
            return False
        return True

    def _done(self, outcome: RunOutcome) -> RunOutcome:
        outcome.audit_errors = list(self._audit_errors)
        return outcome

    @property
    def _provenance(self) -> dict:
        return {"source": self.source, "provider": self.settings.llm_provider}

    # -- tool construction -----------------------------------------------------
    def _tool_for(self, capability: str, tool_name: str | None = None):
        if capability in self.tools_override:
            return self.tools_override[capability]
        if tool_name and tool_name in self.tools_override:
            return self.tools_override[tool_name]
        from ..tools.http_security import HttpSecurityTool
        from ..tools.passive_recon import PassiveReconTool
        from ..tools.tls_analysis import TlsAnalysisTool
        builders = {
            "passive-recon": lambda: PassiveReconTool(self.settings, executor=self.executor),
            "http-security-analysis": lambda: HttpSecurityTool(self.settings),
            "tls-security-analysis": lambda: TlsAnalysisTool(self.settings),
        }
        builder = builders.get(tool_name or normalize_capability(capability))
        if builder is None:
            raise ToolError(f"no tool registered for capability {capability!r} "
                            "(phase 1 implements Tier 0-2 capabilities only)")
        return builder()

    def _tool_info(self, capability: str, tool) -> dict:
        name = getattr(tool, "name", capability)
        info = {"name": name, "capability": capability, "cyberops_version": __version__,
                "python": _sys.version.split()[0]}
        if capability in ("http-security-analysis", "tls-security-analysis"):
            info["openssl"] = _ssl.OPENSSL_VERSION
        if capability == "passive-recon" and "dig" in self.executor.registered:
            info.update(self.executor.binary_info("dig"))
        return info

    # -- planning --------------------------------------------------------------
    def plan_command(self, command: str, explicit_target: str | None = None) -> Plan:
        plan = self.router.plan(command, explicit_target=explicit_target)
        if self.provider is not None and getattr(self.provider, "name", "") != "mock":
            self._apply_provider_suggestion(plan, command)
        return plan

    def _apply_provider_suggestion(self, plan: Plan, command: str) -> None:
        try:
            suggestion = self.provider.suggest_plan(command)  # type: ignore[union-attr]
        except Exception as exc:
            plan.provider_note = f"provider unavailable ({sanitize_text(exc, 160)}); deterministic plan stands"
            return
        if suggestion is None:
            return
        known = set(self.registry.capabilities())
        suggested = [c for c in suggestion.capabilities if c in known]
        if not suggested:
            if suggestion.capabilities:
                plan.provider_note = "provider suggested unknown capabilities; ignored"
            return
        if suggestion.target and plan.hostname and suggestion.target.lower() not in plan.hostname:
            plan.provider_note = "provider target disagrees with extracted target; ignored"
            return
        extra = [c for c in suggested if c not in plan.capabilities]
        if extra and plan.capabilities:
            plan.provider_note = (f"provider also suggested {extra}; not executed "
                                  "(deterministic plan is the ceiling)")
        elif set(suggested) < set(plan.capabilities):
            plan.provider_note = "provider suggested a subset; full deterministic plan retained"

    # -- execution ----------------------------------------------------------------
    def execute_plan(self, plan: Plan, attester: str = "", attested: bool = False,
                     approved: bool = False) -> RunOutcome:
        self._audit_errors = []
        outcome = RunOutcome(plan=plan)
        if plan.refusal:
            outcome.refused, outcome.error = True, plan.refusal
            self._audit("plan_refused", command=plan.command, reason=plan.refusal)
            return self._done(outcome)
        if plan.clarification or not plan.capabilities:
            outcome.refused = True
            outcome.error = plan.clarification or "no capability selected"
            self._audit("plan_clarification", command=plan.command, reason=outcome.error)
            return self._done(outcome)
        if not attested or not (attester or "").strip():
            outcome.refused = True
            outcome.error = ("Authorisation required before any contact: confirm you own the "
                             "target or hold written authorisation (CLI: --attest --attester NAME). "
                             "No network contact was made.")
            self._audit("authorisation_refused", target=plan.target_as_supplied,
                        capabilities=",".join(plan.capabilities))
            return self._done(outcome)

        if plan.capabilities == ["security-reporting"]:
            return self._report_only(plan, outcome)

        # Refuse the old fixed-workflow execution path unless OmniRoute has
        # authenticated successfully and the selected model proved tool calls.
        # Check every planned skill's approval first so no gateway request or
        # target contact happens on a locally refused plan.
        for capability in plan.capabilities:
            skill = self.registry.by_capability(capability)
            if skill and skill.manifest.permission == "deny":
                outcome.refused = True
                outcome.error = f"skill {skill.id!r} has permission=deny and will not run"
                self._audit("skill_denied", capability=capability, target=plan.hostname)
                return self._done(outcome)
            if skill and skill.manifest.permission == "ask" and not approved:
                outcome.refused = True
                outcome.error = (f"approval required for {capability!r} (permission=ask); "
                                 "no contact was made")
                self._audit("approval_refused", capability=capability, target=plan.hostname,
                            attester=attester.strip())
                return self._done(outcome)
            if skill and skill.manifest.contact_tier >= 3:
                outcome.refused = True
                outcome.error = f"capability {capability!r} is Tier 3; phase 1 refuses Tier 3"
                self._audit("tier_refused", capability=capability, target=plan.hostname)
                return self._done(outcome)
        if self.provider is not None and getattr(self.provider, "name", "") == "omniroute":
            try:
                self.provider.connect_and_verify()
            except ProviderError as exc:
                outcome.error = sanitize_text(exc, 300)
                self._audit("provider_unavailable", target=plan.hostname,
                            reason=outcome.error)
                return self._done(outcome)

        authorisation = Authorisation(target_as_supplied=plan.target_as_supplied,
                                      attester=attester.strip())
        records_dicts: list[dict] = []
        approval_refused = False
        for capability in plan.capabilities:
            if capability == "security-reporting":
                continue
            skill = self.registry.by_capability(capability)
            tier = skill.manifest.contact_tier if skill else 2
            if tier >= 3:
                outcome.error = f"capability {capability!r} is Tier {tier}; phase 1 refuses Tier 3"
                self._audit("tier_refused", capability=capability, target=plan.hostname)
                continue
            # Approval gate (v0.2): permission=ask skills need explicit
            # approval on top of attestation. Decided here, re-checked in
            # _run_capability via resolve_skill (defence in depth).
            approval: Approval | None = None
            if skill is not None and skill.manifest.permission == "ask":
                if not approved:
                    approval_refused = True
                    msg = (f"approval required for {capability!r} (permission=ask): "
                           "pass --approve-tier2 (CLI) / approved=true (API). "
                           "No contact was made with this capability.")
                    outcome.error = (outcome.error + "; " if outcome.error else "") + msg
                    self._audit("approval_refused", capability=capability,
                                target=plan.hostname, attester=attester.strip())
                    continue
                approval = Approval(approved_by=attester.strip(), capabilities=[capability])
                self._audit("approval_granted", capability=capability,
                            target=plan.hostname, attester=attester.strip())
            record = self._run_capability(capability, plan, authorisation, tier, outcome,
                                          approved=approved, approval=approval)
            if record is not None:
                outcome.records.append(record)
                records_dicts.append(record.to_dict())

        if approval_refused and not outcome.records:
            outcome.refused = True
        outcome.report = build_report(records_dicts, assumptions=plan.assumptions,
                                      target=plan.hostname)
        outcome.report_markdown = render_markdown(outcome.report)
        outcome.report_html = render_html(outcome.report)
        return self._done(outcome)

    def _run_capability(self, capability: str, plan: Plan, authorisation: Authorisation,
                        tier: int, outcome: RunOutcome, approved: bool = False,
                        approval: Approval | None = None):
        redact = self.settings.redaction_terms
        try:
            # Skill resolution first (permission/deny/approval), then tool
            # construction (constructors do no network contact), then the
            # manifest-tier vs tool-tier cross-check. Fail-closed throughout.
            resolved = resolve_skill(self.registry, capability, approved=approved,
                                     tool_tier=None)
            tool = self._tool_for(capability, resolved.tool_name or None)
            resolve_skill(self.registry, capability, approved=approved,
                          tool_tier=getattr(tool, "contact_tier", None))
            tier = resolved.contact_tier
        except (ToolError, AuthorisationError) as exc:
            record = EvidenceRecord.start(
                capability=capability, target_as_supplied=plan.target_as_supplied, tier=tier,
                authorisation=authorisation, tool={"name": capability},
                approval=approval, provenance=self._provenance)
            record.finish({}, errors=[sanitize_text(exc, 512)], redact_terms=redact)
            outcome.evidence_paths.append(str(self.store.save(record)))
            self._audit("capability_error", capability=capability, target=plan.hostname,
                        run_id=record.run_id, error=sanitize_text(exc, 200))
            outcome.error = (outcome.error + "; " if outcome.error else "") + sanitize_text(exc, 300)
            return record
        record = EvidenceRecord.start(
            capability=capability, target_as_supplied=plan.target_as_supplied, tier=tier,
            authorisation=authorisation, tool=self._tool_info(capability, tool),
            approval=approval, provenance=self._provenance)
        try:
            parsed = parse_target(plan.target_as_supplied,
                                  allow_path=(capability == "http-security-analysis"))
            if capability == "passive-recon":
                apex = parse_target(parsed.hostname)
                resolved = self._passive_resolved(apex, record)
                target_for_tool = apex
            else:
                target_for_tool = parsed
                resolved = resolve_and_check(target_for_tool,
                                             allow_private_lab=self.settings.allow_private_lab_targets)
            record.target_validated = target_for_tool.https_url() if capability != "passive-recon" \
                else f"https://{target_for_tool.hostname}/"
            record.resolved_addresses_checked = list(resolved)
            produced = tool.run(target_for_tool, resolved)
        except (ValidationError, ToolError) as exc:
            record.finish({}, errors=[sanitize_text(exc, 512)], redact_terms=redact)
            outcome.evidence_paths.append(str(self.store.save(record)))
            self._audit("capability_error", capability=capability, target=plan.hostname,
                        run_id=record.run_id, error=sanitize_text(exc, 200))
            outcome.error = (outcome.error + "; " if outcome.error else "") + \
                f"{capability}: {sanitize_text(exc, 300)}"
            return record
        record.finish(produced.get("result", {}), errors=produced.get("errors", []),
                      findings=produced.get("findings", []),
                      arguments=produced.get("arguments", []),
                      resolved=produced.get("resolved", resolved),
                      target_validated=record.target_validated,
                      redact_terms=redact)
        outcome.evidence_paths.append(str(self.store.save(record)))
        self._audit("capability_run", capability=capability, target=plan.hostname,
                    run_id=record.run_id, contact_tier=tier,
                    attester=authorisation.attester, at=utcnow_iso())
        return record

    def _passive_resolved(self, apex, record) -> list[str]:
        try:
            return resolve_and_check(apex, allow_private_lab=self.settings.allow_private_lab_targets)
        except ValidationError as exc:
            if "could not resolve" in str(exc):
                return []  # RDAP/CT/DNS-baseline still valuable; tool records empties honestly
            raise

    @staticmethod
    def _record_hostname(data: dict) -> str:
        """Exact hostname for a stored evidence record (V-09).

        Prefers target_validated, falls back to target_as_supplied; both are
        parsed with the same strict validator the run itself used. Returns
        "" for records that don't parse (they are then never matched).
        """
        for field in ("target_validated", "target_as_supplied"):
            raw = data.get(field)
            if not raw or not isinstance(raw, str):
                continue
            try:
                return parse_target(raw, allow_path=True).hostname
            except ValidationError:
                continue
        return ""

    def _report_only(self, plan: Plan, outcome: RunOutcome) -> RunOutcome:
        loaded: list[dict] = []
        directory = self.store.directory
        if directory.is_dir():
            for path in sorted(directory.glob("*.json")):
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                # V-09: match on the exact validated hostname field, never
                # on substrings of the whole record (which mixed
                # notexample.com / example.com.evil.com into example.com
                # reports).
                if plan.hostname and self._record_hostname(data) == plan.hostname:
                    loaded.append(data)
        if not loaded:
            outcome.error = ("security-reporting: no evidence found for this target; "
                             "run a capability first (reports never invent findings).")
            self._audit("report_no_evidence", target=plan.hostname)
        outcome.report = build_report(loaded, assumptions=plan.assumptions,
                                      target=plan.hostname)
        if not loaded:
            outcome.report["not_checked"] = [
                "security-reporting: no evidence records supplied for this target"]
        outcome.report_markdown = render_markdown(outcome.report)
        outcome.report_html = render_html(outcome.report)
        self._audit("report_generated", target=plan.hostname, evidence_count=len(loaded))
        return self._done(outcome)

    # -- convenience entry points ---------------------------------------------
    def run_command(self, command: str, attester: str = "", attested: bool = False,
                    explicit_target: str | None = None, approved: bool = False) -> RunOutcome:
        plan = self.plan_command(command, explicit_target=explicit_target)
        return self.execute_plan(plan, attester=attester, attested=attested, approved=approved)

    def assess(self, capability: str, target: str, attester: str = "",
               attested: bool = False, approved: bool = False) -> RunOutcome:
        capability = normalize_capability(capability)
        plan = Plan(command=f"assess {capability} {target}", target_as_supplied=target,
                    capabilities=[capability])
        try:
            plan.hostname = parse_target(target, allow_path=True).hostname
        except ValidationError as exc:
            plan.clarification = f"Target invalid: {exc}"
            plan.capabilities = []
        return self.execute_plan(plan, attester=attester, attested=attested, approved=approved)
