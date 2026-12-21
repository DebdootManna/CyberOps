"""Core data models (SECURITYCAPABILITIES §7.1 evidence shape)."""

from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .sanitize import redact_obj, sanitize_text

ATTESTATION_STATEMENT = (
    "I confirm I own this target or hold written authorisation to assess it, "
    "and I understand CyberOps phase 1 performs only the declared tier contact."
)


def verify_evidence_dict(data: dict) -> bool:
    """Recompute the V-07 full-record hash over a stored evidence dict.

    Mirrors EvidenceRecord.finish: payload = whole record minus
    raw_output_sha256, with each finding's derived evidence_ref excluded.
    Returns False (never raises) on any mismatch or malformed input.
    """
    try:
        if not isinstance(data, dict) or not data.get("raw_output_sha256"):
            return False
        payload = {k: v for k, v in data.items() if k != "raw_output_sha256"}
        payload["findings"] = [
            {kk: vv for kk, vv in f.items() if kk != "evidence_ref"}
            if isinstance(f, dict) else f
            for f in payload.get("findings", []) or []
        ]
        return canonical_sha256(payload) == data["raw_output_sha256"]
    except Exception:
        return False


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_run_id() -> str:
    return f"run-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"


def canonical_sha256(payload: Any) -> str:
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(blob).hexdigest()


def observation_sha256(observation: Any) -> str:
    """Independently recompute one recorded observation's canonical hash.

    Mirrors ``WebsiteTools._record`` exactly: the hash covers the complete
    observation dict with only its own ``sha256`` field excluded, using stable
    ASCII-preserving JSON encoding. Keeping the formula here lets a consumer
    verify a stored observation from its own bytes without trusting the agent.
    """
    if not isinstance(observation, dict):
        raise TypeError("observation must be a dict")
    payload = {k: v for k, v in observation.items() if k != "sha256"}
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def verify_observation_hashes(observations: Any) -> list[str]:
    """Return the IDs whose stored hash does not match their stored bytes.

    An empty result means every observation is independently verifiable.
    Malformed entries are reported (never silently skipped) so a consumer
    cannot mistake a broken evidence file for a verified one.
    """
    mismatches: list[str] = []
    if not isinstance(observations, (list, tuple)):
        # An empty result must mean "verified", so malformed input is never
        # silently reported as valid.
        return ["<malformed: observations is not a list>"]
    for item in observations:
        identifier = str(item.get("id", "<unknown>")) if isinstance(item, dict) else "<non-dict>"
        try:
            expected = observation_sha256(item)
        except (TypeError, ValueError):
            mismatches.append(identifier)
            continue
        if not isinstance(item, dict) or item.get("sha256") != expected:
            mismatches.append(identifier)
    return mismatches


@dataclass
class Authorisation:
    """Recorded attestation. Chat text alone is never sufficient (§1.1)."""

    target_as_supplied: str
    attester: str
    attested_at: str = field(default_factory=utcnow_iso)
    statement: str = ATTESTATION_STATEMENT

    @property
    def statement_id(self) -> str:
        return hashlib.sha256(self.statement.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "attested_by": sanitize_text(self.attester, 128),
            "attested_at": self.attested_at,
            "statement_id": self.statement_id,
            "statement": self.statement,
        }


@dataclass
class Approval:
    """Explicit approval for `ask`-permission (higher-risk) skills (v0.2).

    Separate from attestation: attestation says *authorised to assess*;
    approval says *proceed with this Tier-2 contact now*. Both are recorded.
    """

    approved_by: str
    capabilities: list[str]
    approved_at: str = field(default_factory=utcnow_iso)

    def to_dict(self) -> dict[str, Any]:
        return {"approved_by": sanitize_text(self.approved_by, 128),
                "approved_at": self.approved_at,
                "capabilities": [sanitize_text(c, 64) for c in self.capabilities]}


@dataclass
class Finding:
    """An observed, evidence-backed statement. Never a bare hypothesis."""

    check: str
    title: str
    severity: str  # Informational | Low | Medium | High (catalogue-assigned)
    severity_basis: str
    observed: str
    expected: str = ""
    remediation: str = ""
    evidence_ref: str = ""  # "<run_id> sha256:<hash>"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvidenceRecord:
    run_id: str
    capability: str
    target_as_supplied: str
    target_validated: str
    contact_tier: int
    started_at: str
    finished_at: str
    authorisation: Authorisation
    tool: dict[str, Any]
    arguments: list[str]
    resolved_addresses_checked: list[str]
    result: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    raw_output_sha256: str = ""
    approval: Approval | None = None
    provenance: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def start(cls, capability: str, target_as_supplied: str, tier: int,
              authorisation: Authorisation, tool: dict[str, Any],
              approval: "Approval | None" = None,
              provenance: dict[str, Any] | None = None) -> "EvidenceRecord":
        return cls(
            run_id=new_run_id(),
            capability=capability,
            target_as_supplied=target_as_supplied,
            target_validated="",
            contact_tier=tier,
            started_at=utcnow_iso(),
            finished_at="",
            authorisation=authorisation,
            tool=tool,
            arguments=[],
            resolved_addresses_checked=[],
            approval=approval,
            provenance=dict(provenance or {}),
        )

    def finish(self, result: dict[str, Any], errors: list[str] | None = None,
               findings: list[Finding] | None = None, arguments: list[str] | None = None,
               resolved: list[str] | None = None, target_validated: str = "",
               redact_terms: list[str] | tuple[str, ...] = ()) -> None:
        # Redaction happens BEFORE hashing so stored bytes match the hash.
        if redact_terms:
            result = redact_obj(result, redact_terms)
            errors = redact_obj(list(errors or []), redact_terms)
            # V-15: redact Finding *values* field-by-field — never keys, so a
            # term matching a field name cannot crash reconstruction.
            findings = [
                Finding(**{k: (redact_obj(v, redact_terms) if isinstance(v, str) else v)
                           for k, v in f.to_dict().items()})
                for f in (findings or [])
            ]
        self.result = result
        self.errors = list(errors or [])
        self.findings = list(findings or [])
        if arguments is not None:
            self.arguments = [sanitize_text(a, 256) for a in arguments]
            if redact_terms:
                self.arguments = redact_obj(self.arguments, redact_terms)
        if resolved is not None:
            self.resolved_addresses_checked = list(resolved)
        if target_validated:
            self.target_validated = target_validated
        self.finished_at = utcnow_iso()
        # V-07: integrity hash covers the full stored record (authorisation,
        # approval, arguments, findings, target, tool, provenance…), not
        # just result+errors — tampering with any security-relevant field
        # must be detectable. Excluded: the hash itself and each finding's
        # evidence_ref (derived from this hash, so including it is circular).
        # NOTE: this changes the hash scheme versus pre-v0.2 records; old
        # evidence files (local, ephemeral) will not verify under the new
        # scheme and should be regenerated if verification matters.
        payload = self.to_dict()
        payload.pop("raw_output_sha256", None)
        for _f in payload.get("findings", []):
            _f.pop("evidence_ref", None)
        self.raw_output_sha256 = canonical_sha256(payload)
        for f in self.findings:
            if not f.evidence_ref:
                f.evidence_ref = f"{self.run_id} sha256:{self.raw_output_sha256}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "capability": self.capability,
            "target_as_supplied": sanitize_text(self.target_as_supplied, 512),
            "target_validated": self.target_validated,
            "contact_tier": self.contact_tier,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "authorisation": self.authorisation.to_dict(),
            "tool": self.tool,
            "cyberops_version": __version__,
            "arguments": self.arguments,
            "resolved_addresses_checked": self.resolved_addresses_checked,
            "result": self.result,
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
            "raw_output_sha256": self.raw_output_sha256,
            "approval": self.approval.to_dict() if self.approval else None,
            "provenance": self.provenance,
        }
