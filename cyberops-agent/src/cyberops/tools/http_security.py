"""HTTP security analysis — Tier 2, one budgeted request (SECURITYCAPABILITIES §5).

Stdlib socket+ssl only. Connects to the PINNED resolved IP with SNI/Host set
to the validated hostname (rebinding defence), follows only same-host HTTPS
redirects (and the http→https upgrade form) re-validating each hop, discards
the body beyond a byte count, and sends a transparent User-Agent.
The transport is injectable so tests and the lab server never touch third parties.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
from urllib.parse import urljoin

from ..config import Settings
from ..errors import ToolError
from ..models import Finding
from ..sanitize import looks_like_instruction, sanitize_header_value, sanitize_list, sanitize_text
from ..validation.target import ValidatedTarget, parse_target, resolve_and_check
from .catalogues import http_catalogue

_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def _pinned_ip_is_private(ip_str: str) -> bool:
    """True if a pinned IP is loopback/private (incl. v4-mapped forms).

    Used to scope the lab TLS-verification bypass to private lab targets
    only (V-12): the global --allow-private-lab flag must never silently
    disable verification for public targets.
    """
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(addr.is_private or addr.is_loopback)


def default_fetch(ip: str, hostname: str, port: int, path: str, method: str,
                  user_agent: str, timeout: float, verify_tls: bool,
                  body_cap: int) -> dict:
    """One raw HTTP/1.1 exchange over a pinned-IP TLS socket."""
    ctx = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
    # V-02 defence in depth: never interpolate CR/LF into the request head,
    # even if a caller bypasses Settings.load sanitisation.
    user_agent = sanitize_header_value(user_agent) or "CyberOps"
    try:
        # Include connect() itself in the transport error boundary. Connection
        # refusal and route failures happen before a socket object exists.
        raw = socket.create_connection((ip, port), timeout=timeout)
        raw.settimeout(timeout)
        with ctx.wrap_socket(raw, server_hostname=hostname) as sock:
            alpn = sock.selected_alpn_protocol()
            request = (
                f"{method} {path} HTTP/1.1\r\n"
                f"Host: {hostname}\r\n"
                f"User-Agent: {user_agent}\r\n"
                "Accept: */*\r\nConnection: close\r\n\r\n"
            )
            sock.sendall(request.encode("ascii", "replace"))
            buffer = b""
            header_end = -1
            total_read = 0
            while header_end == -1 and total_read <= body_cap + 65536:
                chunk = sock.recv(16384)
                if not chunk:
                    break
                total_read += len(chunk)
                buffer += chunk
                header_end = buffer.find(b"\r\n\r\n")
                if header_end == -1 and len(buffer) > 65536:
                    raise ToolError("response headers exceeded 64 KiB cap")
            if header_end == -1:
                raise ToolError("response ended before headers completed (timeout or truncated)")
            head = buffer[:header_end].decode("iso-8859-1", "replace")
            lines = head.split("\r\n")
            parts = lines[0].split(" ", 2)
            if len(parts) < 2 or not parts[1].isdigit():
                raise ToolError(f"malformed HTTP status line: {sanitize_text(lines[0], 128)!r}")
            headers: list[tuple[str, str]] = []
            for line in lines[1:]:
                if ":" in line:
                    name, _, value = line.partition(":")
                    headers.append((sanitize_text(name.strip(), 128), sanitize_text(value.strip(), 512)))
            body_bytes_seen = len(buffer) - (header_end + 4)
            # Count (and discard) the remainder up to the cap; never store the body.
            counted = body_bytes_seen
            while counted < body_cap:
                try:
                    chunk = sock.recv(16384)
                except socket.timeout:
                    break
                if not chunk:
                    break
                counted += len(chunk)
            return {
                "status": int(parts[1]), "headers": headers, "body_bytes_counted": counted,
                "body_bytes_capped_at": body_cap, "alpn": alpn,
                "tls_version": sock.version(),
            }
    except ssl.SSLError as exc:
        raise ToolError(f"TLS handshake failed ({exc})") from exc
    except socket.timeout as exc:
        raise ToolError(f"connection timed out after {timeout}s") from exc
    except OSError as exc:
        raise ToolError(f"connection failed: {exc}") from exc


class HttpSecurityTool:
    name = "http-security"
    capability = "http-security-analysis"
    contact_tier = 2

    def __init__(self, settings: Settings, fetch=None, resolver=None):
        self.settings = settings
        self.fetch = fetch or default_fetch
        self.resolver = resolver

    def run(self, target: ValidatedTarget, resolved: list[str]) -> dict:
        s = self.settings
        # V-12: lab verification bypass applies per-hop only when the pinned
        # IP is actually a private/loopback lab address; public targets are
        # always verified against system roots.
        verify = not (s.allow_private_lab_targets
                      and resolved and _pinned_ip_is_private(resolved[0]))
        chain: list[dict] = []
        current = target
        current_ips = resolved
        requests_made = 0
        notes: list[str] = []
        stopped_reason = ""
        final: dict | None = None
        method = "HEAD"

        for hop in range(s.http_max_redirects + 1):
            ip = current_ips[0]
            verify = not (s.allow_private_lab_targets and _pinned_ip_is_private(ip))
            resp = self.fetch(ip, current.hostname, current.port, current.path, method,
                              s.user_agent, float(s.http_timeout_seconds), verify,
                              int(s.http_body_cap_bytes))
            requests_made += 1
            if method == "HEAD" and resp["status"] in (405, 501):
                notes.append("HEAD refused (405/501); fell back to one GET with body discarded.")
                method = "GET"
                continue
            # Sanitise even from injected transports: tool output is untrusted data.
            headers = [(sanitize_text(k, 128), sanitize_text(v, 512)) for k, v in resp["headers"]]
            chain.append({
                "url": current.https_url(), "status": resp["status"], "method": method,
                "headers": [[k, v] for k, v in headers],
                "body_bytes_counted": resp.get("body_bytes_counted", 0),
                "alpn": resp.get("alpn"), "tls_version": resp.get("tls_version"),
                "pinned_ip": ip,
            })
            final = resp
            location = next((v for k, v in headers if k.lower() == "location"), None)
            if resp["status"] not in _REDIRECT_STATUSES or not location:
                break
            if hop >= s.http_max_redirects:
                stopped_reason = f"redirect budget ({s.http_max_redirects}) exhausted"
                break
            next_url = urljoin(current.https_url(), location)
            try:
                nxt = parse_target(next_url, allow_path=True)
            except Exception as exc:  # ValidationError — stop, never follow blindly
                stopped_reason = f"redirect refused: {exc}"
                notes.append(f"Redirect to {sanitize_text(next_url, 256)} stopped: {sanitize_text(exc, 256)}")
                break
            # Hostname check BEFORE resolving: never resolve (let alone contact)
            # a cross-host redirect target in phase 1.
            if nxt.hostname != current.hostname:
                stopped_reason = "cross-host redirect stopped and reported (phase-1 policy)"
                notes.append("Cross-host redirect targets are not followed in phase 1.")
                break
            try:
                nxt_ips = resolve_and_check(nxt, allow_private_lab=s.allow_private_lab_targets,
                                            resolver=self.resolver)
            except Exception as exc:
                stopped_reason = f"redirect refused: {exc}"
                notes.append(f"Redirect to {sanitize_text(next_url, 256)} stopped: {sanitize_text(exc, 256)}")
                break
            if resp["status"] == 303:
                method = "GET"
            current, current_ips = nxt, nxt_ips

        if final is None:
            raise ToolError("no HTTP response obtained")

        headers = [(sanitize_text(k, 128), sanitize_text(v, 512)) for k, v in final["headers"]]
        checks, findings = http_catalogue(int(final["status"]), headers)
        # V-13: same shared heuristic as the DNS path (strong payloads caught).
        suspicious = [sanitize_text(v, 256) for _k, v in headers
                      if looks_like_instruction(v)]
        result = {
            "redirect_chain": chain,
            "final_status": final["status"],
            "final_headers": [[k, v] for k, v in headers],
            "requests_made": requests_made,
            "verify_tls_against_system_roots": verify,
            "scheme_as_supplied": target.scheme_supplied or "https (assumed)",
            "stopped_reason": stopped_reason,
            "notes": notes + sanitize_list(suspicious),
            "suspicious_data_in_headers": suspicious,
            "checks": checks,
            "not_checked": [
                "body vulnerability analysis (body discarded beyond a byte count)",
                "other paths, hosts, methods, forms, or authenticated behaviour",
                "HTTP/3 and browser-rendered behaviour",
                "http->https upgrade redirect over plain HTTP (not contacted in phase 1)",
            ],
            "client": {"python": __import__("sys").version.split()[0], "ssl": ssl.OPENSSL_VERSION},
        }
        return {"result": result, "findings": findings,
                "arguments": [target.https_url()],
                "resolved": [c["pinned_ip"] for c in chain]}
