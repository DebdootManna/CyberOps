"""Passive reconnaissance — Tier 0-1 (SECURITYCAPABILITIES §4).

RDAP (Tier 0), crt.sh Certificate Transparency (Tier 0), DNS baseline +
candidate resolution (Tier 1). No HTTP/TLS contact with the target exists in
this module. Every source degrades honestly: a crt.sh outage yields
"CT not checked", never invented names. All fetchers are injectable for
offline tests; defaults are stdlib urllib + `dig` via the allowlist executor.
"""

from __future__ import annotations

import json
import secrets
import socket
import urllib.error
import urllib.request

from ..config import Settings
from ..models import Finding
from ..sanitize import looks_like_instruction, sanitize_list, sanitize_text
from ..validation.target import ValidatedTarget, parse_target
from .executor import ToolExecutor

_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA")
_RESOLVE_CAP = 200


# -- default fetchers ----------------------------------------------------------
MAX_JSON_BYTES = 2_000_000


def _urllib_json(url: str, timeout: float, user_agent: str,
                 max_bytes: int = MAX_JSON_BYTES) -> dict | list:
    """Bounded JSON fetch (V-14): never read an unbounded response body."""
    req = urllib.request.Request(url, headers={"User-Agent": user_agent, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(max_bytes)
        if len(data) == max_bytes and resp.read(1):
            raise ValueError(f"response exceeds {max_bytes}-byte bound")
        return json.loads(data.decode("utf-8", "replace"))


def _validated_dns_name(name: object) -> str | None:
    """Canonical hostname for DNS execution, or None if not safe (V-06).

    CT names and CNAME targets are attacker-influenced data. Anything that
    is not a strict hostname (leading dash, wildcard, whitespace, slashes,
    invalid labels, …) must never reach a DNS resolver call — least of all
    a `dig` argv. Returns the IDNA-canonical hostname on success.
    """
    if not isinstance(name, str):
        return None
    clean = name.strip().rstrip(".")
    if not clean or clean.startswith(("-", "*")):
        return None
    try:
        return parse_target(clean).hostname
    except Exception:
        return None


def make_dig_dns(executor: ToolExecutor | None, timeout: float):
    """DNS lookup fn via `dig` (argv array) with socket fallback for A/AAAA."""
    def _dig(host: str, rtype: str) -> list[str]:
        # V-06 defence in depth: never hand dig an option-shaped argument.
        # (Candidate/CNAME names are strictly validated in run() before
        # reaching here; this guard also covers apex/DMARC callers. It is
        # deliberately looser than parse_target — e.g. _dmarc labels are
        # legitimate DNS names that dig must still query.)
        if not host or host.startswith("-") or any(
                c.isspace() or ord(c) < 32 or c in '/\\' for c in host):
            return []
        if executor is not None and "dig" in executor.registered:
            res = executor.run_binary("dig", [host, rtype, "+time=5", "+tries=1", "+noall", "+answer"],
                                      timeout=timeout + 2)
            rows: list[str] = []
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[3] == rtype:
                    rows.append(" ".join(parts[4:]))
            return rows
        # Fallback: address records only (honest subset, noted by caller).
        if rtype in ("A", "AAAA"):
            infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
            return sorted({i[4][0] for i in infos})
        return []
    return _dig


def _registrar_name(entity: dict) -> str:
    # RDAP vCard: "vcardArray": ["vcard", [ ["fn", {}, "text", "Name"], ... ]]
    vcard_array = entity.get("vcardArray") or []
    fields = vcard_array[1] if len(vcard_array) > 1 and isinstance(vcard_array[1], list) else []
    for field in fields:
        if isinstance(field, list) and field and field[0] == "fn" and len(field) > 3:
            return sanitize_text(field[3], 256)
    for sub in entity.get("entities", []) or []:
        found = _registrar_name(sub)
        if found:
            return found
    return ""


def parse_rdap(payload: dict) -> dict:
    """Minimal registrant data by design: registrar/dates/status/nameservers."""
    registrar = ""
    def walk(entity):
        nonlocal registrar
        if registrar:
            return
        roles = entity.get("roles") or []
        if "registrar" in roles:
            registrar = _registrar_name(entity)
            return
        for sub in entity.get("entities", []) or []:
            walk(sub)
    for entity in payload.get("entities", []) or []:
        walk(entity)
    if not registrar:
        for entity in payload.get("entities", []) or []:
            registrar = _registrar_name(entity)
            if registrar:
                break
    events = {str(e.get("eventAction", "")): sanitize_text(e.get("eventDate", ""), 64)
              for e in payload.get("events", []) or [] if isinstance(e, dict)}
    return {
        "registrar": sanitize_text(registrar, 256),
        "status": sanitize_list(payload.get("status", []), 16, 128),
        "registration_date": events.get("registration", ""),
        "expiration_date": events.get("expiration", ""),
        "last_changed": events.get("last changed", ""),
        "nameservers": sanitize_list(
            [ns.get("ldhName", "") for ns in payload.get("nameservers", []) or []
             if isinstance(ns, dict)], 16, 253),
        "secure_dns": bool((payload.get("secureDNS") or {}).get("delegationSigned")),
        "rdap_link": sanitize_text(payload.get("about", "") or payload.get("self", ""), 256),
        "note": "Registrant personal data intentionally not collected/republished.",
    }


def parse_ct(entries: list, apex: str, cap: int) -> dict:
    by_name: dict[str, dict] = {}
    cert_name_counts: dict[int, int] = {}
    raw_names_per_cert: dict[int, set[str]] = {}
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        cert_id = entry.get("id")
        names = set()
        for field in (entry.get("name_value", ""), entry.get("common_name", "")):
            for name in str(field).splitlines():
                name = name.strip().lower().rstrip(".")
                if name:
                    names.add(name)
        if cert_id is not None:
            raw_names_per_cert.setdefault(int(cert_id), set()).update(names)
        for name in names:
            rec = by_name.setdefault(name, {"hostname": name, "cert_ids": [], "first_seen": "",
                                            "issuers": [], "shared_cert": False})
            if cert_id is not None and int(cert_id) not in rec["cert_ids"]:
                rec["cert_ids"].append(int(cert_id))
            nb = str(entry.get("not_before", ""))
            if nb and (not rec["first_seen"] or nb < rec["first_seen"]):
                rec["first_seen"] = sanitize_text(nb, 32)
            issuer = sanitize_text(entry.get("issuer_name", ""), 256)
            if issuer and issuer not in rec["issuers"]:
                rec["issuers"].append(issuer)
    for cert_id, names in raw_names_per_cert.items():
        # A cert covering many unrelated registrable domains is a bundled CDN
        # cert: those names are probable false positives (grade Unconfirmed).
        # V-05: registrable domain = last two labels in order (approximation:
        # public-suffix lists such as co.uk are not consulted — a cert for
        # a.example.co.uk + b.other.co.uk would collide, erring toward
        # "shared", the safe direction).
        registrable = {".".join(n.split(".")[-2:]) for n in names if "." in n}
        shared = len(registrable) > 3 or len(names) > 25
        cert_name_counts[cert_id] = len(names)
        if shared:
            for name in names:
                if name in by_name:
                    by_name[name]["shared_cert"] = True
    candidates = []
    for name in sorted(by_name):
        if name == apex or name.endswith("." + apex) or apex.endswith("." + name):
            candidates.append(by_name[name])
    truncated = len(candidates) > cap
    return {"candidates": candidates[:cap], "total_names_seen": len(by_name),
            "in_scope_names": len(candidates), "truncated_at_cap": truncated,
            "shared_cert_names": sum(1 for c in candidates if c["shared_cert"])}


def grade_candidate(name: str, apex: str, classification: str, shared_cert: bool) -> tuple[str, str]:
    """(inventory_confidence, attribution_confidence) per §4 grading."""
    if classification == "invalid-name":  # V-06: never resolved, never trusted
        return "Unconfirmed", "Unconfirmed"
    under_apex = name == apex or name.endswith("." + apex)
    inventory = "Confirmed" if under_apex else "Unconfirmed"
    if shared_cert or classification in ("cname-only", "does-not-resolve"):
        attribution = "Unconfirmed"
    elif classification == "resolves" and under_apex:
        attribution = "Confirmed"
    elif classification == "resolves":
        attribution = "Probable"
    else:
        attribution = "Unconfirmed"
    return inventory, attribution


class PassiveReconTool:
    name = "passive-recon"
    capability = "passive-recon"
    contact_tier = 1  # max tier used (0 = RDAP/CT, 1 = DNS)

    def __init__(self, settings: Settings, executor: ToolExecutor | None = None,
                 dns_fn=None, rdap_fn=None, ct_fn=None):
        self.settings = settings
        self.executor = executor
        ua = settings.user_agent
        self.dns_fn = dns_fn or make_dig_dns(executor, float(settings.dns_timeout_seconds))
        self.rdap_fn = rdap_fn or (lambda d: _urllib_json(f"https://rdap.org/domain/{d}", 15.0, ua))
        self.ct_fn = ct_fn or (lambda d: _urllib_json(
            f"https://crt.sh/?q=%25.{d}&output=json", 20.0, ua))

    def run(self, target: ValidatedTarget, resolved: list[str]) -> dict:
        s = self.settings
        apex = target.hostname
        errors: list[str] = []
        suspicious: list[str] = []
        from .. import __version__ as _v
        tool_info = {"name": "cyberops-passive-recon", "version": _v,
                     "binary": "python-stdlib + dig(if present)"}
        if self.executor is not None and "dig" in self.executor.registered:
            tool_info = {"name": "cyberops-passive-recon", "version": "0.2.1",
                         **self.executor.binary_info("dig")}

        # RDAP (Tier 0)
        rdap: dict = {}
        try:
            rdap = parse_rdap(self.rdap_fn(apex) or {})
        except Exception as exc:
            errors.append(f"RDAP unavailable: {sanitize_text(exc, 200)}")

        # DNS baseline (Tier 1)
        dns_records: dict[str, list[str]] = {}
        try:
            for rtype in _RECORD_TYPES:
                try:
                    values = [sanitize_text(v, 512) for v in self.dns_fn(apex, rtype)]
                except Exception as exc:
                    errors.append(f"DNS {rtype} query failed: {sanitize_text(exc, 160)}")
                    values = []
                dns_records[rtype] = values
                suspicious += [v for v in values if looks_like_instruction(v)]
        except Exception as exc:
            errors.append(f"DNS baseline failed: {sanitize_text(exc, 200)}")

        # DMARC (Tier 1, well-known name — not a guessed DKIM selector)
        dmarc: list[str] = []
        try:
            dmarc = [sanitize_text(v, 512) for v in self.dns_fn(f"_dmarc.{apex}", "TXT")]
            suspicious += [v for v in dmarc if looks_like_instruction(v)]
        except Exception as exc:
            errors.append(f"DMARC query failed: {sanitize_text(exc, 160)}")

        # CT (Tier 0)
        ct: dict = {"candidates": [], "total_names_seen": 0, "in_scope_names": 0,
                    "truncated_at_cap": False, "shared_cert_names": 0}
        ct_status = "ok"
        try:
            ct = parse_ct(self._ct_entries(apex), apex, int(s.ct_max_names))
        except Exception as exc:
            ct_status = f"unavailable: {sanitize_text(exc, 200)}"
            errors.append(f"Certificate Transparency unavailable: {sanitize_text(exc, 200)}")

        # Wildcard sanity probe (Tier 1) before trusting bulk resolution.
        wildcard = False
        wildcard_status = "checked"
        try:
            probe_name = f"cyberops-wildcard-{secrets.token_hex(6)}.{apex}"
            wildcard = bool(self.dns_fn(probe_name, "A"))
            if wildcard:
                errors.append("Wildcard DNS detected: bulk resolution results are not meaningful.")
        except Exception as exc:
            wildcard_status = f"inconclusive: {sanitize_text(exc, 160)}"

        # Candidate classification (Tier 1), bounded.
        classified: list[dict] = []
        leads: list[dict] = []
        to_resolve = ct["candidates"][:_RESOLVE_CAP]
        for cand in to_resolve:
            # V-06: CT-derived names are untrusted data. Validate before any
            # DNS call; invalid names are inventoried as Unconfirmed and
            # never reach the resolver/dig layer.
            dns_name = _validated_dns_name(cand["hostname"])
            if dns_name is None:
                classified.append({**cand, "classification": "invalid-name",
                                   "cname_target": "", "addresses": [],
                                   "inventory_confidence": "Unconfirmed",
                                   "attribution_confidence": "Unconfirmed"})
                continue
            cname_target = ""
            addrs: list[str] = []
            try:
                cnames = self.dns_fn(dns_name, "CNAME")
                cname_target = sanitize_text(cnames[0], 253) if cnames else ""
                if not cname_target:
                    addrs = [sanitize_text(a, 253) for a in self.dns_fn(dns_name, "A")]
            except Exception:
                addrs = []
            if cname_target:
                classification = "cname-only"
                # Dangling-CNAME candidate lead: vendor target does not
                # resolve. Only check when the CNAME target itself is a
                # valid DNS name (V-06); an invalid target is not a lead,
                # it is unverifiable data (already recorded above).
                vendor_name = _validated_dns_name(cname_target)
                if vendor_name is not None:
                    try:
                        vendor_addrs = self.dns_fn(vendor_name, "A")
                    except Exception:
                        vendor_addrs = []
                    if not vendor_addrs:
                        leads.append({"type": "dangling-cname-candidate", "host": cand["hostname"],
                                      "cname_target": cname_target,
                                      "note": "Verify takeover risk; this is a lead, not a conclusion."})
            elif addrs:
                classification = "resolves"
            else:
                classification = "does-not-resolve"
            inv, attr = grade_candidate(cand["hostname"], apex, classification,
                                        bool(cand.get("shared_cert")))
            if wildcard and classification == "resolves":
                attr = "Unconfirmed"
            classified.append({**cand, "classification": classification,
                               "cname_target": cname_target, "addresses": addrs[:8],
                               "inventory_confidence": inv, "attribution_confidence": attr})

        spf = [v for v in dns_records.get("TXT", []) if "v=spf1" in v]
        posture = {
            "spf_as_published": bool(spf), "dmarc_as_published": bool(dmarc),
            "caa_as_published": bool(dns_records.get("CAA")),
            "dkim": "not checked (no evidenced selector; selectors are never guessed)",
        }
        findings: list[Finding] = []
        if not dmarc:
            findings.append(Finding("dmarc_as_published", "No DMARC record as published", "Informational",
                                    "Catalogue: email-auth posture observation from DNS as published",
                                    "(absent at _dmarc." + apex + ")", "DMARC TXT record",
                                    "Publish a DMARC record (start with p=none monitoring, then enforce)."))
        if not spf:
            findings.append(Finding("spf_as_published", "No SPF record as published", "Informational",
                                    "Catalogue: email-auth posture observation from DNS as published",
                                    "(no v=spf1 TXT at apex)", "SPF TXT record if the domain sends mail",
                                    "Publish SPF if the domain sends mail; otherwise consider a null SPF."))
        if not dns_records.get("CAA"):
            findings.append(Finding("caa_as_published", "No CAA record as published", "Informational",
                                    "Catalogue: issuance-control posture observation",
                                    "(absent)", "CAA records restricting issuers",
                                    "Consider CAA records naming authorised CAs."))

        result = {
            "rdap": rdap, "rdap_status": "ok" if rdap else "unavailable",
            "dns": dns_records, "dmarc_txt": dmarc,
            "email_auth_posture": posture,
            "certificate_transparency": {k: v for k, v in ct.items() if k != "candidates"},
            "ct_status": ct_status,
            "wildcard_dns_detected": wildcard, "wildcard_probe_status": wildcard_status,
            "candidates": classified,
            "candidates_truncated_for_resolution": len(ct["candidates"]) > len(to_resolve),
            "leads": leads,
            "suspicious_data_in_dns": suspicious[:20],
            "not_checked": [
                "DKIM (no evidenced selector)",
                "Tier 2 contact: HTTP/TLS to the target was not performed by this capability",
                "CT completeness: CT logs are not an inventory (wildcard/private-CA/HTTP-only hosts may be absent)",
            ] + ([] if ct_status == "ok" else ["Certificate Transparency: " + ct_status]),
            "contact_note": "Tier 0 (RDAP/CT) + Tier 1 (DNS via resolver). No traffic to target web servers.",
        }
        return {"result": result, "findings": findings,
                "arguments": [f"rdap {apex}", f"dns {apex} {'/'.join(_RECORD_TYPES)}",
                              f"ct {apex}", f"resolve <={_RESOLVE_CAP} candidates"],
                "resolved": resolved}

    def _ct_entries(self, apex: str) -> list:
        entries = self.ct_fn(apex)
        return entries if isinstance(entries, list) else []
