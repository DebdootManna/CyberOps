"""Deterministic endpoint intelligence, adaptive planning, and finding validation.

Pure, network-free helpers built over recorded CyberOps observations. They
never contact targets, never execute target code, and never promote unverified
model interpretations or inferred JS/OpenAPI routes to confirmed findings or
verified live endpoints.
"""

from __future__ import annotations

import copy
import re
from typing import Any
from urllib.parse import urlsplit

from ..sanitize import sanitize_text

_SEVERITY_RANK = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
    "Informational": 0,
}

_ASSET_SUFFIXES = (
    ".css", ".js", ".mjs", ".map", ".svg", ".ico", ".png",
    ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".woff", ".woff2", ".ttf", ".otf",
)
_DOC_SUFFIXES = (".xml", ".txt", ".pdf", ".json", ".yaml", ".yml")
_AUTH_PATH_RE = re.compile(
    r"(?:^|/)(?:log[-_]?in|sign[-_]?in|auth|oauth|sso|token|session|account|register|sign[-_]?up|password|reset)(?:/|$|[.?])",
    re.I,
)
_API_PATH_RE = re.compile(
    r"(?:^|/)(?:api|v[0-9]+|graphql|rest|rpc|openapi|swagger|api[-_]?docs)(?:/|$|[.?])",
    re.I,
)
_STATE_CHANGE_RE = re.compile(
    r"(?:^|/)(?:log[-_]?out|delete|remove|unsubscribe|purchase|checkout|transfer|approve|reset|confirm)(?:/|$)",
    re.I,
)


def _as_list(value: Any) -> list:
    return list(value) if isinstance(value, (list, tuple, set)) else []


def _classify_endpoint_category(url: str, *, content_type: str = "",
                                has_password_form: bool = False,
                                is_form_action: bool = False,
                                is_api_source: bool = False) -> str:
    try:
        path = urlsplit(url).path.lower()
    except ValueError:
        path = ""
    if has_password_form or _AUTH_PATH_RE.search(path):
        return "auth_interface"
    if is_api_source or _API_PATH_RE.search(path):
        return "api_candidate"
    if is_form_action:
        return "form_action"
    if path.endswith(_ASSET_SUFFIXES):
        return "asset"
    if path.endswith(_DOC_SUFFIXES) or "json" in content_type.lower() or "xml" in content_type.lower():
        return "document"
    return "page"


def _auth_indicators_for_page(url: str, page: dict) -> list[str]:
    indicators: list[str] = []
    if _AUTH_PATH_RE.search(urlsplit(url).path if "://" in url else url):
        indicators.append("auth_path")
    for form in _as_list(page.get("forms")):
        if not isinstance(form, dict):
            continue
        for field in _as_list(form.get("inputs")):
            if isinstance(field, dict) and str(field.get("type", "")).lower() == "password":
                if "password_form" not in indicators:
                    indicators.append("password_form")
                break
    if _as_list(page.get("cookies")):
        indicators.append("set_cookie")
    for header in _as_list(page.get("headers")):
        if not isinstance(header, (list, tuple)) or len(header) != 2:
            continue
        name, value = str(header[0]).lower(), str(header[1]).lower()
        if name == "www-authenticate" and "www_authenticate" not in indicators:
            indicators.append("www_authenticate")
        if name == "access-control-allow-credentials" and value.strip() == "true":
            if "cors_credentials" not in indicators:
                indicators.append("cors_credentials")
    if page.get("status") in (401, 403):
        indicators.append(f"http_{page.get('status')}")
    return sorted(set(indicators))


_VERIFICATION_PRECEDENCE = {
    "observed_verified": 3,
    "discovered": 2,
    "inferred": 1,
    "unverified_reference": 0,
}


def build_endpoint_inventory(page_map: dict, observations: list[dict], *,
                             target=None, allowed_hosts: set[str] | None = None,
                             allow_private_lab: bool = False,
                             validator=None, display_fn=None) -> dict:
    """Build a structured, provenance-tracked endpoint inventory.

    Strictly separates:
    - ``observed_verified``: actually fetched over HTTP during this assessment.
    - ``discovered``: found in HTML links, forms, sitemap.xml, robots.txt, or crawl queue.
    - ``inferred``: documented in OpenAPI or matched via a static JS method hint.
    - ``unverified_reference``: raw same-origin path reference from static JS.

    Out-of-scope URLs are never added to the in-scope endpoint list.
    """
    entries: dict[str, dict] = {}
    analyzed_evidence_ids: set[str] = set()
    for obs in _as_list(observations):
        if isinstance(obs, dict) and obs.get("tool") == "analyze_security_config":
            data = obs.get("data") if isinstance(obs.get("data"), dict) else {}
            ev_id = data.get("evidence_id")
            if isinstance(ev_id, str) and ev_id:
                analyzed_evidence_ids.add(ev_id)

    def _scope_check(raw_url: str) -> tuple[str, str] | None:
        if not isinstance(raw_url, str) or not raw_url:
            return None
        if target is None or validator is None:
            return raw_url, raw_url
        try:
            cand = validator(raw_url, target, allowed_hosts or set(), allow_private_lab)
        except Exception:
            return None
        disp = display_fn(cand.url) if display_fn else cand.url
        return disp, cand.url

    def _upsert(url: str, *, identity: str = "", verification: str,
                source: str, discovery_method: str, evidence_id: str = "",
                methods: list[str] | None = None, method_confidence: str = "unknown",
                content_type: str = "", http_status: int | None = None,
                source_asset: str = "", auth_indicators: list[str] | None = None,
                category_hint: str = "", assessment_status: str = "") -> None:
        if not isinstance(url, str) or not url:
            return
        key = identity or url
        if key not in entries and "=[redacted]" in url:
            for existing_key, existing in entries.items():
                if existing["url"] == url:
                    key = existing_key
                    break
        try:
            path = urlsplit(url).path or "/"
        except ValueError:
            path = "/"
        entry = entries.get(key)
        if entry is None:
            entry = entries[key] = {
                "url": url,
                "path": path,
                "methods": [],
                "method_confidence": "unknown",
                "category": category_hint or _classify_endpoint_category(url, content_type=content_type),
                "sources": [],
                "discovery_methods": [],
                "verification_status": verification,
                "verified": verification == "observed_verified",
                "assessment_status": "pending",
                "content_type": "",
                "http_status": None,
                "auth_indicators": [],
                "evidence_ids": [],
                "source_assets": [],
            }
        # Upgrade verification only monotonically; never downgrade verified to unverified.
        if _VERIFICATION_PRECEDENCE[verification] > _VERIFICATION_PRECEDENCE[entry["verification_status"]]:
            entry["verification_status"] = verification
        entry["verified"] = entry["verification_status"] == "observed_verified"
        if source and source not in entry["sources"]:
            entry["sources"].append(source)
        if discovery_method and discovery_method not in entry["discovery_methods"]:
            entry["discovery_methods"].append(discovery_method)
        if evidence_id and evidence_id not in entry["evidence_ids"]:
            entry["evidence_ids"].append(evidence_id)
        if source_asset and source_asset not in entry["source_assets"]:
            entry["source_assets"].append(source_asset)
        for m in methods or ():
            if isinstance(m, str) and m.strip():
                mu = m.strip().upper()
                if mu not in entry["methods"]:
                    entry["methods"].append(mu)
        conf_rank = {"observed": 4, "documented": 3, "form_declared": 2, "hinted": 1, "unknown": 0}
        if conf_rank.get(method_confidence, 0) > conf_rank.get(entry["method_confidence"], 0):
            entry["method_confidence"] = method_confidence
        if content_type and not entry["content_type"]:
            entry["content_type"] = content_type
        if http_status is not None and entry["http_status"] is None:
            entry["http_status"] = http_status
        for ind in auth_indicators or ():
            if ind not in entry["auth_indicators"]:
                entry["auth_indicators"].append(ind)
        if category_hint:
            # Prefer high-signal categories over generic page/route_reference.
            cat_rank = {"auth_interface": 5, "api_candidate": 4, "form_action": 3,
                        "document": 2, "page": 1, "asset": 0, "route_reference": 0}
            if cat_rank.get(category_hint, 0) > cat_rank.get(entry["category"], 0):
                entry["category"] = category_hint
        else:
            computed = _classify_endpoint_category(
                url, content_type=entry["content_type"],
                has_password_form="password_form" in entry["auth_indicators"],
                is_api_source=(source == "openapi"))
            cat_rank = {"auth_interface": 5, "api_candidate": 4, "form_action": 3,
                        "document": 2, "page": 1, "asset": 0, "route_reference": 0}
            if cat_rank.get(computed, 0) > cat_rank.get(entry["category"], 0):
                entry["category"] = computed
        if assessment_status == "assessed" or (
                assessment_status == "fetched_only" and entry["assessment_status"] == "pending"):
            entry["assessment_status"] = assessment_status

    pages = page_map if isinstance(page_map, dict) else {}
    # 1. Observed & verified fetched pages.
    for canon_url, page in pages.items():
        if not isinstance(page, dict):
            continue
        disp = page.get("url") if isinstance(page.get("url"), str) and page.get("url") else canon_url
        ev_id = str(page.get("evidence_id", ""))
        indicators = _auth_indicators_for_page(disp, page)
        a_status = "assessed" if ev_id in analyzed_evidence_ids else "fetched_only"
        _upsert(
            disp, identity=canon_url if isinstance(canon_url, str) else disp,
            verification="observed_verified", source="fetch", discovery_method="http_get",
            evidence_id=ev_id, methods=["GET"], method_confidence="observed",
            content_type=str(page.get("content_type", "")),
            http_status=page.get("status") if isinstance(page.get("status"), int) else None,
            auth_indicators=indicators, assessment_status=a_status,
        )

    # 2. HTML links, scripts, and forms discovered on fetched pages.
    for canon_url, page in pages.items():
        if not isinstance(page, dict):
            continue
        page_disp = page.get("url") if isinstance(page.get("url"), str) and page.get("url") else canon_url
        ev_id = str(page.get("evidence_id", ""))
        links = _as_list(page.get("links"))
        canon_links = _as_list(page.get("_canonical_links"))
        for idx, link in enumerate(links):
            if not isinstance(link, str) or not link:
                continue
            ident = canon_links[idx] if idx < len(canon_links) and isinstance(canon_links[idx], str) else link
            _upsert(link, identity=ident, verification="discovered", source="html",
                    discovery_method="html_link", evidence_id=ev_id, source_asset=page_disp)
        for script_url in _as_list(page.get("script_urls")):
            if not isinstance(script_url, str) or not script_url:
                continue
            _upsert(script_url, verification="discovered", source="html",
                    discovery_method="html_script", evidence_id=ev_id,
                    source_asset=page_disp, category_hint="asset")
        for form in _as_list(page.get("forms")):
            if not isinstance(form, dict) or form.get("out_of_scope"):
                continue
            action = form.get("action")
            if not isinstance(action, str) or not action:
                continue
            method = str(form.get("method") or "GET").upper()
            has_pw = any(isinstance(inp, dict) and str(inp.get("type", "")).lower() == "password"
                         for inp in _as_list(form.get("inputs")))
            _upsert(
                action, verification="discovered", source="form",
                discovery_method="html_form", evidence_id=ev_id,
                methods=[method], method_confidence="form_declared",
                source_asset=page_disp,
                auth_indicators=["password_form"] if has_pw else [],
                category_hint="auth_interface" if has_pw else "form_action",
            )

    # 3. Observations: crawl, robots/sitemap, JS static extraction, OpenAPI.
    origin_prefix = ""
    if (target is not None and isinstance(getattr(target, "hostname", None), str)
            and isinstance(getattr(target, "scheme", None), str)
            and isinstance(getattr(target, "port", None), int)):
        default_port = 443 if target.scheme == "https" else 80
        host = f"[{target.hostname}]" if ":" in target.hostname else target.hostname
        origin_prefix = f"{target.scheme}://{host}" + ("" if target.port == default_port else f":{target.port}")

    for obs in _as_list(observations):
        if not isinstance(obs, dict):
            continue
        tool = obs.get("tool")
        ev_id = str(obs.get("id", ""))
        obs_url = str(obs.get("url", ""))
        data = obs.get("data") if isinstance(obs.get("data"), dict) else {}
        if tool == "crawl_site":
            for route in _as_list(data.get("routes_discovered")):
                scoped = _scope_check(route)
                if scoped:
                    _upsert(scoped[0], identity=scoped[1], verification="discovered",
                            source="crawl", discovery_method="crawl_discovery", evidence_id=ev_id)
        elif tool == "inspect_robots_sitemap":
            for sm in _as_list(data.get("sitemaps")):
                scoped = _scope_check(sm)
                if scoped:
                    _upsert(scoped[0], identity=scoped[1], verification="discovered",
                            source="robots.txt", discovery_method="robots_directive",
                            evidence_id=ev_id, source_asset=obs_url, category_hint="document")
            for loc in _as_list(data.get("locations")):
                scoped = _scope_check(loc)
                if scoped:
                    _upsert(scoped[0], identity=scoped[1], verification="discovered",
                            source="sitemap.xml", discovery_method="sitemap_xml",
                            evidence_id=ev_id, source_asset=obs_url)
        elif tool == "inspect_javascript":
            # Promote the script file itself to observed_verified since it was fetched!
            _upsert(obs_url, verification="observed_verified", source="fetch",
                    discovery_method="http_get", evidence_id=ev_id,
                    methods=["GET"], method_confidence="observed",
                    content_type=str(data.get("content_type", "")),
                    http_status=data.get("http_status") if isinstance(data.get("http_status"), int) else None,
                    category_hint="asset", assessment_status="assessed")
            hints_by_url: dict[str, list[str]] = {}
            for hint in _as_list(data.get("api_endpoint_candidates")):
                if isinstance(hint, dict) and isinstance(hint.get("url"), str):
                    m = str(hint.get("method") or "").upper()
                    hints_by_url.setdefault(hint["url"], [])
                    if m and m not in hints_by_url[hint["url"]]:
                        hints_by_url[hint["url"]].append(m)
            for ref in _as_list(data.get("same_origin_route_references")):
                if not isinstance(ref, str) or not ref:
                    continue
                if ref in hints_by_url:
                    _upsert(ref, verification="inferred", source="javascript",
                            discovery_method="static_js_api_pattern", evidence_id=ev_id,
                            methods=hints_by_url[ref] or None,
                            method_confidence="hinted" if hints_by_url[ref] else "unknown",
                            source_asset=obs_url, category_hint="api_candidate")
                else:
                    _upsert(ref, verification="unverified_reference", source="javascript",
                            discovery_method="static_js_regex", evidence_id=ev_id,
                            source_asset=obs_url)
        elif tool == "inspect_openapi":
            for route in _as_list(data.get("routes")):
                if not isinstance(route, dict) or not isinstance(route.get("path"), str):
                    continue
                raw_path = route["path"]
                full = (origin_prefix + raw_path) if (origin_prefix and raw_path.startswith("/")) else raw_path
                scoped = _scope_check(full) if full.startswith(("http://", "https://")) else (full, full)
                if not scoped:
                    continue
                methods = [str(m).upper() for m in _as_list(route.get("methods_documented"))
                           if isinstance(m, str)]
                _upsert(scoped[0], identity=scoped[1], verification="inferred",
                        source="openapi", discovery_method="openapi_spec",
                        evidence_id=ev_id, methods=methods,
                        method_confidence="documented" if methods else "unknown",
                        source_asset=obs_url, category_hint="api_candidate")

    # Sort deterministically and compute summary statistics.
    items = sorted(entries.values(), key=lambda e: (e["url"], e["category"]))
    for entry in items:
        entry["sources"].sort()
        entry["discovery_methods"].sort()
        entry["methods"].sort()
        entry["auth_indicators"].sort()
        entry["evidence_ids"].sort()
        entry["source_assets"].sort()

    by_verification = {k: 0 for k in _VERIFICATION_PRECEDENCE}
    by_source: dict[str, int] = {}
    by_category: dict[str, int] = {}
    by_assessment: dict[str, int] = {}
    api_total = 0
    api_verified = 0
    for entry in items:
        by_verification[entry["verification_status"]] += 1
        for src in entry["sources"]:
            by_source[src] = by_source.get(src, 0) + 1
        cat = entry["category"]
        by_category[cat] = by_category.get(cat, 0) + 1
        ast = entry["assessment_status"]
        by_assessment[ast] = by_assessment.get(ast, 0) + 1
        if cat == "api_candidate":
            api_total += 1
            if entry["verified"]:
                api_verified += 1

    verified_count = by_verification["observed_verified"]
    return {
        "endpoints": items,
        "summary": {
            "total": len(items),
            "verified_count": verified_count,
            "unverified_count": len(items) - verified_count,
            "by_verification_status": by_verification,
            "by_source": dict(sorted(by_source.items())),
            "by_category": dict(sorted(by_category.items())),
            "by_assessment_status": dict(sorted(by_assessment.items())),
            "api_candidates_total": api_total,
            "api_candidates_verified": api_verified,
            "api_candidates_unverified": api_total - api_verified,
        },
    }


def build_planning_brief(*, target_url: str, mode: str, page_map: dict,
                         observations: list[dict], findings: list[dict],
                         endpoint_inventory: dict, activated_skills: dict,
                         iterations_remaining: int, http_requests_remaining: int,
                         pages_remaining: int, api_spec_detected: bool = False,
                         api_spec_analyzed: bool = False) -> dict:
    """Produce a deterministic, bounded priority brief for adaptive planning.

    Highlights uninvestigated high-value assets, coverage/evidence gaps, and
    already-completed checks so the model avoids redundant calls.
    """
    priorities: list[dict] = []
    analyzed_ids = {
        str((o.get("data") or {}).get("evidence_id", ""))
        for o in _as_list(observations)
        if isinstance(o, dict) and o.get("tool") == "analyze_security_config"
    }
    inspected_scripts = {
        str(o.get("url", ""))
        for o in _as_list(observations)
        if isinstance(o, dict) and o.get("tool") == "inspect_javascript"
    }
    fetched_urls = {
        str((p or {}).get("url", ""))
        for p in (page_map or {}).values() if isinstance(p, dict)
    }

    # 1. Homepage / fetched page deterministic security analysis gap.
    for obs in _as_list(observations):
        if isinstance(obs, dict) and obs.get("tool") == "http_request" and obs.get("id") not in analyzed_ids:
            priorities.append({
                "priority": "high",
                "action": "analyze_security_config",
                "target": str(obs.get("id")),
                "skill_required": "http-security-analysis",
                "why": "Deterministic header/cookie analysis has not yet run on this fetched response.",
            })
            break

    # 2. Uninspected OpenAPI/Swagger document.
    if api_spec_detected and not api_spec_analyzed:
        priorities.append({
            "priority": "high",
            "action": "inspect_openapi",
            "target": target_url,
            "skill_required": "api-security-review",
            "why": "An API specification was fetched during reconnaissance but not yet parsed/reviewed.",
        })

    # 3. Uninspected same-origin JavaScript assets.
    uninspected_js: list[str] = []
    for page in (page_map or {}).values():
        if not isinstance(page, dict):
            continue
        for script_url in _as_list(page.get("script_urls")):
            if isinstance(script_url, str) and script_url not in inspected_scripts and script_url not in uninspected_js:
                uninspected_js.append(script_url)
    for js_url in uninspected_js[:3]:
        priorities.append({
            "priority": "medium",
            "action": "inspect_javascript",
            "target": js_url,
            "skill_required": "client-side-security-review",
            "why": "Same-origin script has not been statically inspected for route or API references.",
        })

    # 4. Uninvestigated discovered auth interfaces or pages (skip query/state-changing).
    candidates = [
        ep for ep in _as_list(endpoint_inventory.get("endpoints"))
        if isinstance(ep, dict)
        and ep.get("verification_status") == "discovered"
        and ep.get("category") in ("auth_interface", "page", "api_candidate")
        and ep.get("url") not in fetched_urls
        and "=[redacted]" not in ep.get("url", "")
        and not _STATE_CHANGE_RE.search(ep.get("path", ""))
    ]
    candidates.sort(key=lambda e: (
        0 if e.get("category") == "auth_interface" else 1 if e.get("category") == "api_candidate" else 2,
        e.get("url", ""),
    ))
    if candidates and pages_remaining > 0 and http_requests_remaining > 0:
        if len(candidates) >= 2:
            priorities.append({
                "priority": "high" if len(fetched_urls) <= 1 else "medium",
                "action": "crawl_site",
                "target": target_url,
                "skill_required": "website-recon",
                "why": f"{len(candidates)} discovered same-origin endpoint(s) remain uninvestigated (including auth/API leads).",
            })
        else:
            top = candidates[0]
            priorities.append({
                "priority": "medium",
                "action": "http_request",
                "target": top["url"],
                "skill_required": "website-recon",
                "why": f"Discovered {top['category']} endpoint has not yet been fetched.",
            })

    # 5. Session/cookie contextual follow-up if cookies or auth interfaces exist.
    has_session_surface = any(
        bool(_as_list(p.get("cookies"))) or bool(_auth_indicators_for_page(p.get("url", ""), p))
        for p in (page_map or {}).values() if isinstance(p, dict)
    )
    if has_session_surface and "session-security-review" not in (activated_skills or {}):
        priorities.append({
            "priority": "low",
            "action": "activate_skill",
            "target": "session-security-review",
            "skill_required": "session-security-review",
            "why": "Cookies or authentication interfaces were observed; session guidance may inform interpretation.",
        })

    # Trim to bounded length and adapt to remaining budget.
    if iterations_remaining <= 1 or http_requests_remaining <= 0:
        budget_note = "critical_budget: prefer complete_assessment with honest coverage notes"
    elif iterations_remaining <= 3 or http_requests_remaining <= 3:
        budget_note = "low_budget: prioritize high-priority single checks only"
    else:
        budget_note = "normal"

    return {
        "mode": mode,
        "budget_status": budget_note,
        "remaining": {
            "iterations": max(0, int(iterations_remaining)),
            "http_requests": max(0, int(http_requests_remaining)),
            "pages": max(0, int(pages_remaining)),
        },
        "already_fetched_count": len(fetched_urls),
        "already_analyzed_evidence_ids": sorted(x for x in analyzed_ids if x),
        "already_inspected_scripts": sorted(inspected_scripts)[:20],
        "uninvestigated_candidates_count": len(candidates),
        "next_priorities": priorities[:5],
    }


def validate_and_deduplicate_findings(findings: list[dict],
                                      observations: list[dict],
                                      activated_skills: dict,
                                      associate_fn) -> tuple[list[dict], list[dict], dict]:
    """Validate evidence links, prevent unsupported escalation, and deduplicate.

    - Findings without valid non-error observations are moved to ``rejected``.
    - Each validated finding carries ``evidence_hashes`` mapping obs ID -> sha256.
    - Model interpretations can never exceed ``Low`` severity / ``medium`` confidence
      or claim ``confirmed_observation`` / demonstrable exploitability.
    - Duplicate findings are merged deterministically with combined evidence IDs.
    """
    obs_by_id = {
        str(o["id"]): o for o in _as_list(observations)
        if isinstance(o, dict) and isinstance(o.get("id"), str)
    }
    disallowed_evidence_tools = {"tool_error", "validate_scope", "omniroute_chat"}

    validated_raw: list[dict] = []
    rejected: list[dict] = []
    duplicates_merged = 0
    seen_det: dict[tuple[str, str], dict] = {}
    seen_model: dict[tuple[str, str, tuple[str, ...]], dict] = {}

    for original in _as_list(findings):
        if not isinstance(original, dict):
            rejected.append({"title": "(malformed finding)", "reason": "finding entry is not a dict"})
            continue
        f = copy.deepcopy(original)
        ev_ids = [str(eid) for eid in _as_list(f.get("evidence_ids")) if isinstance(eid, str) and eid]
        valid_ev = [eid for eid in ev_ids if eid in obs_by_id and obs_by_id[eid].get("tool") not in disallowed_evidence_tools]
        valid_ev = list(dict.fromkeys(valid_ev))
        if not valid_ev:
            rejected.append({
                "title": sanitize_text(f.get("title", "(untitled)"), 160),
                "classification": str(f.get("classification", "")),
                "reason": "finding lacks valid non-error assessment evidence references",
                "evidence_ids_cited": ev_ids[:10],
            })
            continue
        f["evidence_ids"] = valid_ev
        f["evidence_hashes"] = {
            eid: str(obs_by_id[eid].get("sha256", ""))
            for eid in valid_ev if obs_by_id[eid].get("sha256")
        }
        f.setdefault("owning_skill", f.get("skill", ""))
        is_model = f.get("classification") == "potential_model_interpretation" or f.get("origin") == "model_interpretation"
        f["origin"] = "model_interpretation" if is_model else f.get("origin") or "deterministic_catalogue"
        f["skill_activated"] = f.get("owning_skill", "") in (activated_skills or {})
        f["exploitability_proven"] = False

        if is_model:
            f["classification"] = "potential_model_interpretation"
            sev = str(f.get("severity", "Low"))
            if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK["Low"]:
                f.setdefault("proposed_severity", sev)
                f["severity"] = "Low"
            conf = str(f.get("confidence", "low"))
            if conf not in ("low", "medium"):
                f.setdefault("proposed_confidence", conf)
                f["confidence"] = "medium"
            f["validation_status"] = "unconfirmed_interpretation"
            f["finding_nature"] = "contextual_interpretation"
            dedup_key = (
                sanitize_text(f.get("title", ""), 160).lower().strip(),
                str(f.get("affected_url", "")),
                tuple(sorted(valid_ev)),
            )
            if dedup_key in seen_model:
                duplicates_merged += 1
                continue
            seen_model[dedup_key] = f
            validated_raw.append(f)
        else:
            f["classification"] = "confirmed_observation"
            sev = str(f.get("severity", "Informational"))
            f["validation_status"] = "informational" if sev == "Informational" else "validated_observation"
            f["finding_nature"] = (
                "informational_observation" if sev == "Informational"
                else "missing_control_or_configuration"
            )
            dedup_key = (str(f.get("check", "") or f.get("title", "")), str(f.get("affected_url", "")))
            existing = seen_det.get(dedup_key)
            if existing is not None:
                duplicates_merged += 1
                for eid in valid_ev:
                    if eid not in existing["evidence_ids"]:
                        existing["evidence_ids"].append(eid)
                existing["evidence_hashes"].update(f["evidence_hashes"])
                continue
            seen_det[dedup_key] = f
            validated_raw.append(f)

    retained, contextual = associate_fn(validated_raw)
    for item in contextual:
        item["validation_status"] = "associated_contextual_interpretation"
        item["exploitability_proven"] = False

    summary = {
        "confirmed_observations": sum(
            1 for f in retained if f.get("classification") == "confirmed_observation"
            and f.get("severity") != "Informational"
        ),
        "informational_observations": sum(
            1 for f in retained if f.get("classification") == "confirmed_observation"
            and f.get("severity") == "Informational"
        ),
        "potential_interpretations": sum(
            1 for f in retained if f.get("classification") == "potential_model_interpretation"
        ),
        "contextual_interpretations": len(contextual),
        "duplicates_merged": duplicates_merged,
        "rejected_count": len(rejected),
        "rejected_findings": rejected,
    }
    return retained, contextual, summary


def build_remediation_plan(findings: list[dict]) -> list[dict]:
    """Group validated findings into prioritized, deduplicated remediation actions."""
    grouped: dict[tuple[str, str], dict] = {}
    for f in _as_list(findings):
        if not isinstance(f, dict):
            continue
        rem = sanitize_text(f.get("remediation", ""), 600).strip()
        if not rem:
            continue
        severity = str(f.get("severity", "Informational"))
        classification = str(f.get("classification", ""))
        key = (rem.lower(), classification)
        entry = grouped.get(key)
        if entry is None:
            entry = grouped[key] = {
                "priority_rank": _SEVERITY_RANK.get(severity, 0),
                "severity": severity,
                "classification": classification,
                "recommendation": rem,
                "related_titles": [],
                "affected_urls": [],
                "evidence_ids": [],
            }
        else:
            if _SEVERITY_RANK.get(severity, 0) > entry["priority_rank"]:
                entry["priority_rank"] = _SEVERITY_RANK.get(severity, 0)
                entry["severity"] = severity
        title = sanitize_text(f.get("title", ""), 160)
        if title and title not in entry["related_titles"]:
            entry["related_titles"].append(title)
        url = str(f.get("affected_url", ""))
        if url and url not in entry["affected_urls"]:
            entry["affected_urls"].append(url)
        for eid in _as_list(f.get("evidence_ids")):
            if isinstance(eid, str) and eid and eid not in entry["evidence_ids"]:
                entry["evidence_ids"].append(eid)

    items = sorted(
        grouped.values(),
        key=lambda e: (
            -e["priority_rank"],
            0 if e["classification"] == "confirmed_observation" else 1,
            e["recommendation"].lower(),
        ),
    )
    for idx, item in enumerate(items, start=1):
        item["priority"] = idx
        item["evidence_ids"].sort()
        item["affected_urls"].sort()
    return items
