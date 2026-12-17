"""Severity catalogues (pure functions over collected data).

Severity comes from here, never from model mood (SECURITYCAPABILITIES §5-6).
Basis cited is OWASP WSTG/ASVS-class guidance; exact mapping is a v0.1
proposal for owner sign-off (ARCHITECTURE.md §8). Missing hardening headers
are never Critical here; banners are Informational.
"""

from __future__ import annotations

import re

from ..models import Finding
from ..sanitize import sanitize_text

_SESSION_LIKE = re.compile(r"(sess|session|auth|token|jwt|sid|login)", re.I)


def _check(check: str, status: str, observed: str, expected: str,
           severity: str = "", remediation: str = "") -> dict:
    return {"check": check, "status": status, "observed": sanitize_text(observed),
            "expected": expected, "severity": severity, "remediation": remediation}


def _finding(check, title, severity, basis, observed, expected, remediation) -> Finding:
    return Finding(check=check, title=title, severity=severity, severity_basis=basis,
                   observed=sanitize_text(observed), expected=expected, remediation=remediation)


def _hdr(headers: list[tuple[str, str]], name: str) -> list[str]:
    return [v for k, v in headers if k.lower() == name.lower()]


def http_catalogue(status: int, headers: list[tuple[str, str]]) -> tuple[list[dict], list[Finding]]:
    checks: list[dict] = []
    findings: list[Finding] = []
    add = checks.append

    add(_check("http_status", "observed", str(status), "recorded as evidence"))

    # HSTS
    hsts = _hdr(headers, "Strict-Transport-Security")
    if not hsts:
        add(_check("hsts_present", "absent", "", "Strict-Transport-Security on HTTPS responses", "Medium",
                   "Send Strict-Transport-Security with max-age >= 31536000 and includeSubDomains after confirming HTTPS-only readiness."))
        findings.append(_finding("hsts_present", "Missing HSTS header", "Medium",
                                  "OWASP WSTG/ASVS-class guidance: HSTS absent on an HTTPS site",
                                  "(absent)", "Strict-Transport-Security present",
                                  "Enable HSTS (ramp max-age; preload absence is not a failure)."))
    else:
        value = hsts[0]
        m = re.search(r"max-age=(\d+)", value, re.I)
        if not m:
            add(_check("hsts_max_age", "malformed", value, "max-age directive present", "Low"))
            findings.append(_finding("hsts_max_age", "HSTS without usable max-age", "Low",
                                      "Catalogue: malformed HSTS", value, "max-age=<seconds>", "Fix max-age directive."))
        elif int(m.group(1)) < 31536000:
            add(_check("hsts_max_age", "short", value, "max-age >= 31536000 recommended", "Low"))
            findings.append(_finding("hsts_max_age", "HSTS max-age shorter than one year", "Low",
                                      "Catalogue: short HSTS max-age", value, "max-age >= 31536000",
                                      "Raise max-age gradually to >= 31536000."))
        else:
            add(_check("hsts_present", "pass", value, "Strict-Transport-Security present"))
        if "includesubdomains" not in value.lower().replace(" ", ""):
            add(_check("hsts_includesubdomains", "absent", value, "includeSubDomains (recommended)", "Informational"))

    # CSP + clickjacking
    csp = _hdr(headers, "Content-Security-Policy")
    frame_ancestors = bool(csp and "frame-ancestors" in csp[0].lower())
    xfo = _hdr(headers, "X-Frame-Options")
    if not csp:
        add(_check("csp_present", "absent", "", "Content-Security-Policy present", "Medium",
                   "Deploy a CSP (start report-only), including frame-ancestors."))
        findings.append(_finding("csp_present", "Missing Content-Security-Policy", "Medium",
                                  "OWASP WSTG/ASVS-class guidance: CSP absent",
                                  "(absent)", "Content-Security-Policy present",
                                  "Deploy CSP; rollout via report-only first."))
    else:
        add(_check("csp_present", "pass", csp[0], "Content-Security-Policy present"))
        if not frame_ancestors:
            add(_check("csp_frame_ancestors", "absent", csp[0], "frame-ancestors directive", "Low"))
            findings.append(_finding("csp_frame_ancestors", "CSP lacks frame-ancestors", "Low",
                                      "Catalogue: clickjacking defence relies on legacy header only" if xfo else "Catalogue: no frame-ancestors",
                                      csp[0][:256], "frame-ancestors present (or X-Frame-Options as legacy companion)",
                                      "Add frame-ancestors (e.g. 'none' or a self/partner allowlist)."))
    if not xfo and not frame_ancestors:
        add(_check("x_frame_options", "absent", "", "X-Frame-Options or CSP frame-ancestors", "Low"))
        findings.append(_finding("x_frame_options", "No clickjacking protection header", "Low",
                                  "Catalogue: neither X-Frame-Options nor frame-ancestors",
                                  "(absent)", "X-Frame-Options and/or frame-ancestors",
                                  "Send X-Frame-Options: DENY/SAMEORIGIN and/or CSP frame-ancestors."))
    elif xfo:
        add(_check("x_frame_options", "pass", xfo[0], "X-Frame-Options present"))

    # XCTO
    xcto = _hdr(headers, "X-Content-Type-Options")
    if not xcto or xcto[0].strip().lower() != "nosniff":
        add(_check("x_content_type_options", "absent_or_invalid", xcto[0] if xcto else "", "X-Content-Type-Options: nosniff", "Low"))
        findings.append(_finding("x_content_type_options", "Missing/incorrect X-Content-Type-Options", "Low",
                                  "OWASP guidance: nosniff absent", xcto[0] if xcto else "(absent)",
                                  "nosniff", "Send X-Content-Type-Options: nosniff."))
    else:
        add(_check("x_content_type_options", "pass", xcto[0], "nosniff"))

    # Referrer / Permissions policy (informational hardening)
    for header, check_name in (("Referrer-Policy", "referrer_policy"), ("Permissions-Policy", "permissions_policy")):
        vals = _hdr(headers, header)
        if vals:
            add(_check(check_name, "pass", vals[0], f"{header} present"))
        else:
            add(_check(check_name, "absent", "", f"{header} present (hardening)", "Informational"))
            findings.append(_finding(check_name, f"Missing {header}", "Informational",
                                      "Catalogue: hardening header absent (informational, not a vulnerability)",
                                      "(absent)", f"{header} present",
                                      f"Consider sending a conservative {header}."))

    # Cookies
    cookies = _hdr(headers, "Set-Cookie")
    add(_check("set_cookie_count", "observed", str(len(cookies)), "recorded as evidence"))
    for raw in cookies:
        cookie_name = raw.split("=", 1)[0].strip()
        session_like = bool(_SESSION_LIKE.search(cookie_name))
        low = raw.lower()
        has_secure = "; secure" in low or low.endswith("; secure") or ";secure" in low
        has_httponly = "httponly" in low
        m_same = re.search(r"samesite=([^\s;]+)", low)
        if not has_secure:
            sev = "Medium" if session_like else "Low"
            findings.append(_finding("cookie_secure", f"Cookie {cookie_name!r} lacks Secure", sev,
                                      "Catalogue: Secure flag absent on HTTPS" + (" (session-like cookie)" if session_like else ""),
                                      cookie_name, "Secure attribute",
                                      "Add Secure to cookies set over HTTPS."))
            add(_check("cookie_secure", "absent", cookie_name, "Secure", sev))
        if session_like and not has_httponly:
            findings.append(_finding("cookie_httponly", f"Session-like cookie {cookie_name!r} lacks HttpOnly", "Medium",
                                      "Catalogue: HttpOnly absent on session-like cookie", cookie_name,
                                      "HttpOnly attribute", "Add HttpOnly to session cookies."))
            add(_check("cookie_httponly", "absent", cookie_name, "HttpOnly (session-like)", "Medium"))
        if not m_same:
            sev = "Low" if session_like else "Informational"
            findings.append(_finding("cookie_samesite", f"Cookie {cookie_name!r} lacks SameSite", sev,
                                      "Catalogue: SameSite absent", cookie_name, "SameSite=Lax or Strict",
                                      "Set an explicit SameSite value appropriate to the cookie's use."))
            add(_check("cookie_samesite", "absent", cookie_name, "SameSite present", sev))
        if cookie_name.startswith("__Host-"):
            problems = []
            if not has_secure:
                problems.append("missing Secure")
            if "domain=" in low:
                problems.append("Domain attribute present")
            if "path=/" not in low.replace(" ", ""):
                problems.append("Path is not /")
            if problems:
                findings.append(_finding("cookie_host_prefix", f"__Host- cookie {cookie_name!r} violates prefix rules", "Medium",
                                          "Catalogue: __Host- prefix contract", "; ".join(problems),
                                          "Secure + Path=/ + no Domain", "Fix the __Host- cookie attributes or rename it."))
        if cookie_name.startswith("__Secure-") and not has_secure:
            findings.append(_finding("cookie_secure_prefix", f"__Secure- cookie {cookie_name!r} lacks Secure", "Medium",
                                      "Catalogue: __Secure- prefix contract", cookie_name, "Secure attribute",
                                      "Add Secure or rename the cookie."))

    # Banners (informational only)
    for header, check_name in (("Server", "server_banner"), ("X-Powered-By", "x_powered_by")):
        vals = _hdr(headers, header)
        if vals:
            add(_check(check_name, "observed", vals[0], "banner disclosure is informational only", "Informational"))
            findings.append(_finding(check_name, f"{header} banner disclosed", "Informational",
                                      "Catalogue: banner exposure is informational, not a vulnerability",
                                      vals[0], "(optionally minimise version detail)",
                                      "Optionally reduce banner detail; do not treat as a vulnerability."))

    # CORS observation (CORS-01): a single recorded response, gathered
    # without sending an Origin header. This describes observed header
    # configuration only — it never demonstrates exploitable cross-origin
    # access, and browsers refuse credentialed reads for a wildcard ACAO.
    acao = _hdr(headers, "Access-Control-Allow-Origin")
    acac = _hdr(headers, "Access-Control-Allow-Credentials")
    vary = _hdr(headers, "Vary")
    vary_value = vary[0].strip() if vary else "(absent)"
    if acao:
        val = acao[0].strip()
        creds = bool(acac and acac[0].strip().lower() == "true")
        context = (f"Access-Control-Allow-Origin: {val}; "
                   f"Access-Control-Allow-Credentials: {acac[0] if acac else '(absent)'}; "
                   f"Vary: {vary_value}; Origin header sent: no")
        if val == "*" and creds:
            add(_check("cors_wildcard_credentials", "present", context,
                       "wildcard origin must not be combined with credentials", "Low"))
            findings.append(_finding(
                "cors_wildcard_credentials",
                "Wildcard CORS origin combined with credentials (configuration observed; exploitability not established)", "Low",
                "Catalogue: ACAO:* with Access-Control-Allow-Credentials:true is a risky "
                "configuration pattern, but browsers block credentialed cross-origin reads "
                "for a wildcard origin and no Origin was sent here, so authenticated data "
                "exposure was NOT demonstrated",
                context,
                "explicit origin allowlist; credentials only for trusted origins",
                "Restrict Access-Control-Allow-Origin to named trusted origins when credentials are allowed."))
        elif val == "*":
            add(_check("cors_allow_origin_wildcard", "observed", context,
                       "explicit origin allowlist preferred", "Informational"))
            findings.append(_finding(
                "cors_allow_origin_wildcard",
                "Wildcard CORS origin observed (configuration only; exploitability not established)", "Informational",
                "Catalogue: ACAO:* permits any origin to read this response; without an "
                "Origin probe, credentials context, or evidence the response carries "
                "authenticated data, cross-origin exposure of sensitive data is not established",
                context, "explicit origin allowlist",
                "Scope CORS to the origins that need access; keep credentialed data off wildcard-allowed responses."))
        else:
            add(_check("cors_allow_origin", "observed", context,
                       "recorded (no Origin sent; reflection and exploitability not assessed)"))
    else:
        add(_check("cors_allow_origin", "absent", "", "absent is the same-origin default (no finding)"))

    ctype = _hdr(headers, "Content-Type")
    if not ctype:
        add(_check("content_type", "absent", "", "Content-Type present", "Informational"))
    return checks, findings


def tls_catalogue(cert: dict, validation_error: str | None, negotiated: dict,
                  floor_results: dict[str, bool | None],
                  days_until_expiry: int | None) -> tuple[list[dict], list[Finding]]:
    checks: list[dict] = []
    findings: list[Finding] = []
    add = checks.append

    add(_check("tls_version_negotiated", "observed", negotiated.get("version", ""), "recorded with client config"))
    add(_check("tls_cipher_negotiated", "observed", negotiated.get("cipher", ""), "recorded with client config"))
    cipher_name = str(negotiated.get("cipher", "")).upper()
    if any(w in cipher_name for w in ("RC4", "3DES", "DES", "EXPORT", "NULL", "MD5")):
        findings.append(_finding("tls_cipher", "Weak cipher negotiated", "Medium",
                                  "Catalogue: weak cipher in negotiated suite", cipher_name,
                                  "Strong AEAD cipher suite", "Disable weak ciphers at the terminator."))
        add(_check("tls_cipher", "weak", cipher_name, "strong cipher suite", "Medium"))

    if validation_error:
        sev = "High" if ("expired" in validation_error or "hostname" in validation_error
                         or "mismatch" in validation_error) else "Medium"
        findings.append(_finding("cert_validation", "Certificate validation failed", sev,
                                  "Catalogue: chain/hostname validation against system roots",
                                  validation_error, "Valid chain covering the exact hostname",
                                  "Fix the named defect (renew, cover SAN, or complete the chain)."))
        add(_check("cert_validation", "failed", validation_error, "valid chain for hostname", sev))
    else:
        add(_check("cert_validation", "pass", "valid against system roots", "valid chain for hostname"))

    if days_until_expiry is not None:
        if days_until_expiry < 0:
            add(_check("cert_expiry", "expired", f"{days_until_expiry}d", "certificate currently valid", "High"))
        elif days_until_expiry < 14:
            add(_check("cert_expiry", "expiring_soon", f"{days_until_expiry}d", ">= 14 days remaining", "Medium"))
            findings.append(_finding("cert_expiry", "Certificate expires within 14 days", "Medium",
                                      "Catalogue: imminent expiry", f"{days_until_expiry} days remaining",
                                      "Renew before expiry", "Renew/rotate the certificate now."))
        elif days_until_expiry < 90:
            # TLS-01: a certificate inside the normal rotation window is a
            # lifecycle-maintenance reminder, not a vulnerability signal.
            add(_check("cert_expiry", "observed", f"{days_until_expiry}d", "recorded", "Informational"))
            findings.append(_finding("cert_expiry", "Certificate expires within 90 days (maintenance reminder)", "Informational",
                                      "Catalogue: routine certificate lifecycle maintenance",
                                      f"{days_until_expiry} days remaining",
                                      "Plan renewal inside the normal rotation window",
                                      "Schedule renewal inside the normal rotation window; no confirmed vulnerability is implied."))
        else:
            add(_check("cert_expiry", "pass", f"{days_until_expiry}d", ">= 90 days remaining"))

    key = cert.get("key", {}) if isinstance(cert.get("key"), dict) else {}
    ktype, kbits = str(key.get("type", "")).upper(), int(key.get("bits", 0) or 0)
    if ktype == "RSA" and 0 < kbits < 2048:
        findings.append(_finding("cert_key_size", "RSA key smaller than 2048 bits", "Medium",
                                  "Catalogue: weak RSA key", f"{kbits} bits", ">= 2048 bits",
                                  "Reissue with a >=2048-bit (preferably 3072-bit or EC P-256+) key."))
        add(_check("cert_key_size", "weak", f"{kbits}", ">= 2048", "Medium"))
    elif ktype:
        add(_check("cert_key_size", "pass", f"{ktype} {kbits}", "adequate key strength"))
    sig = str(cert.get("signature_algorithm", "")).upper()
    if "MD5" in sig:
        findings.append(_finding("cert_signature", "MD5 signature algorithm", "High",
                                  "Catalogue: broken signature hash", sig, "SHA-256+ signature",
                                  "Reissue from a CA signing with SHA-256 or stronger."))
    elif "SHA1" in sig or "SHA-1" in sig:
        findings.append(_finding("cert_signature", "SHA-1 signature algorithm", "Medium",
                                  "Catalogue: weak signature hash", sig, "SHA-256+ signature",
                                  "Reissue from a CA signing with SHA-256 or stronger."))
        add(_check("cert_signature", "weak", sig, "SHA-256+", "Medium"))
    elif sig:
        add(_check("cert_signature", "pass", sig, "SHA-256+"))

    for version in ("TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"):
        accepted = floor_results.get(version)
        label = {"TLSv1": "TLS 1.0"}.get(version, version.replace("TLSv", "TLS "))
        if accepted is True:
            if version in ("TLSv1.1", "TLSv1"):
                sev = "Low"
                findings.append(_finding("tls_version_floor", f"Server accepted {label}", sev,
                                          "Catalogue: legacy protocol acceptance is a policy/compliance finding, not Critical",
                                          f"{label} accepted from our client config", f"{label} disabled",
                                          f"Disable {label} at the terminator if no legacy clients require it."))
                add(_check("tls_version_floor", "accepted", label, f"{label} disabled", sev))
            else:
                add(_check("tls_version_floor", "accepted", label, "modern version accepted"))
        elif accepted is False:
            add(_check("tls_version_floor", "refused", label, "recorded"))
        else:
            add(_check("tls_version_floor", "not_checked", label, "handshake budget exhausted or unsupported"))
    return checks, findings
