"""Small, safe-by-default website assessment tools.

Only direct GET requests to the exact authorized origin are available. DNS is
resolved and checked for every request, connections pin the checked address,
redirects are revalidated, response bodies are byte-limited, and no cookies or
authorization headers are sent. HTML and JavaScript are parsed as data only.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import posixpath
import queue
import re
import socket
import ssl
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import parse_qsl, quote, unquote, urljoin, urlsplit, urlunsplit

from .. import __version__
from ..errors import ToolError, ValidationError
from ..sanitize import redact_obj, sanitize_header_value, sanitize_text
from ..validation.target import _is_blocked_ip


@dataclass
class AgentBudget:
    max_iterations: int = 12
    max_http_requests: int = 50
    max_crawl_depth: int = 3
    max_pages: int = 25
    request_timeout_seconds: float = 8.0
    max_response_bytes: int = 1_000_000
    max_duration_seconds: int = 120
    http_requests_used: int = 0
    pages_fetched: int = 0
    started_monotonic: float = field(default_factory=time.monotonic)

    def clamp(self) -> "AgentBudget":
        self.max_iterations = min(30, max(1, int(self.max_iterations)))
        self.max_http_requests = min(200, max(1, int(self.max_http_requests)))
        self.max_crawl_depth = min(5, max(0, int(self.max_crawl_depth)))
        self.max_pages = min(100, max(1, int(self.max_pages)))
        self.request_timeout_seconds = min(30.0, max(1.0, float(self.request_timeout_seconds)))
        self.max_response_bytes = min(2_000_000, max(16_384, int(self.max_response_bytes)))
        self.max_duration_seconds = min(600, max(15, int(self.max_duration_seconds)))
        return self

    def check_time(self) -> None:
        if time.monotonic() - self.started_monotonic >= self.max_duration_seconds:
            raise ToolError("assessment duration budget exhausted")


@dataclass(frozen=True)
class WebTarget:
    supplied: str
    scheme: str
    hostname: str
    port: int
    path: str
    query: str = ""

    @property
    def origin(self) -> tuple[str, str, int]:
        return self.scheme, self.hostname, self.port

    @property
    def url(self) -> str:
        host = f"[{self.hostname}]" if ":" in self.hostname else self.hostname
        default = 443 if self.scheme == "https" else 80
        authority = host if self.port == default else f"{host}:{self.port}"
        return urlunsplit((self.scheme, authority, self.path or "/", self.query, ""))


def _canonical_host(raw: str) -> str:
    host = raw.rstrip(".").lower()
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        try:
            return host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ValidationError("target hostname is invalid") from None


def _validate_url(url: str, target: WebTarget, allowed_hosts: set[str],
                  allow_private_lab: bool) -> WebTarget:
    if not isinstance(url, str) or len(url) > 4096 or any(ord(c) < 32 for c in url):
        raise ValidationError("URL is invalid or too long")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValidationError("URL has an invalid port") from None
    if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username
            or parts.password or parts.fragment):
        raise ValidationError("URL must be HTTP(S), have no credentials, and no fragment")
    host = _canonical_host(parts.hostname)
    if host not in allowed_hosts:
        raise ValidationError(f"host {host!r} is outside the exact authorized host scope")
    port = port or (443 if parts.scheme == "https" else 80)
    candidate = WebTarget(url, parts.scheme, host, port, parts.path or "/", parts.query)
    if candidate.origin != target.origin:
        raise ValidationError("request is outside the original same-origin boundary")
    if port not in (80, 443) and not allow_private_lab:
        raise ValidationError("non-standard ports require explicit local lab authorization")
    return candidate


_STATE_CHANGING_GET = re.compile(
    r"(?:^|/)(?:log[-_]?out|delete|remove|unsubscribe|purchase|checkout|transfer|approve|reset|confirm|execute|trigger|sync|create|update|save|submit|cancel|enable|disable|toggle|activate|deactivate|publish|deploy|send)(?:/|$)",
    re.I,
)


def _likely_state_changing_get(path: str) -> bool:
    decoded = path
    for _ in range(2):
        decoded = unquote(decoded)
    return bool(_STATE_CHANGING_GET.search(decoded))


# Quoted JavaScript strings frequently contain regex fragments such as
# "/([^\\/]*)", "/$" or "/*". This conservative filter rejects obvious regex
# syntax and truncated fragments; passing it NEVER verifies that a URL exists.
_JS_INVALID_PATH_RE = re.compile(r"[\\^\[\]{}|<>()*$`]")


def _plausible_js_reference(value: str) -> bool:
    """Syntax-only plausibility check for a quoted JS path-like string."""
    if not isinstance(value, str) or not value or len(value) > 2048:
        return False
    try:
        path = urlsplit(value).path or "/"
    except ValueError:
        return False
    if any(ord(char) < 32 for char in path):
        return False
    if _JS_INVALID_PATH_RE.search(path):
        return False
    return not path.rstrip("/").endswith((",", ";", "="))


def validate_target(url: str, scope: list[str], allow_private_lab: bool) -> tuple[WebTarget, set[str], list[str]]:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValidationError("target URL has an invalid port") from None
    if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username
            or parts.password or parts.fragment):
        raise ValidationError("target must be an HTTP(S) URL without credentials or fragment")
    host = _canonical_host(parts.hostname)
    allowed = {_canonical_host(s) for s in scope if s.strip()}
    if not allowed or host not in allowed:
        raise ValidationError("target host must exactly match one explicitly authorized scope host")
    port = port or (443 if parts.scheme == "https" else 80)
    if port not in (80, 443) and not allow_private_lab:
        raise ValidationError("non-standard ports require explicit local lab authorization")
    target = WebTarget(url, parts.scheme, host, port, parts.path or "/", parts.query)
    ips = resolve_checked(host, port, allow_private_lab, timeout=5.0)
    if allow_private_lab and any(not ipaddress.ip_address(x).is_loopback for x in ips):
        raise ValidationError("local lab mode permits loopback addresses only")
    return target, allowed, ips


def resolve_checked(host: str, port: int, allow_private_lab: bool,
                    timeout: float = 5.0) -> list[str]:
    try:
        ip = ipaddress.ip_address(host)
        candidates = [str(ip)]
    except ValueError:
        q: queue.Queue = queue.Queue(maxsize=1)
        def lookup():
            try:
                q.put((True, socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
            except Exception as exc:
                q.put((False, exc))
        import threading
        threading.Thread(target=lookup, daemon=True).start()
        try:
            ok, value = q.get(timeout=timeout)
        except queue.Empty:
            raise ToolError("DNS lookup timed out") from None
        if not ok:
            raise ToolError("DNS lookup failed") from None
        candidates = sorted({row[4][0] for row in value})
    if not candidates:
        raise ToolError("DNS returned no addresses")
    checked = []
    for candidate in candidates:
        address = ipaddress.ip_address(candidate)
        if _is_blocked_ip(address, allow_private_lab=allow_private_lab):
            raise ValidationError(f"refusing blocked destination {address}")
        checked.append(str(address))
    return checked


def _resolve_origin(host: str, port: int, allow_private_lab: bool,
                    timeout: float) -> list[str]:
    addresses = resolve_checked(host, port, allow_private_lab, timeout=timeout)
    if allow_private_lab and any(not ipaddress.ip_address(value).is_loopback for value in addresses):
        raise ValidationError("local lab mode permits loopback destinations only")
    return addresses


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag: str, attrs):
        a = {str(k).lower(): str(v or "") for k, v in attrs if k}
        if tag in ("a", "area", "link") and a.get("href"):
            self.links.append(a["href"][:2048])
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"][:2048])
        if tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").upper(),
                          "inputs": []}
        if tag in ("input", "select", "textarea", "button") and self._form is not None:
            self._form["inputs"].append({"name": a.get("name", "")[:128],
                                         "type": a.get("type", tag)[:32],
                                         "required": "required" in a})

    def handle_endtag(self, tag: str):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _safe_display_url(url: str) -> str:
    try:
        p = urlsplit(url)
        query = "&".join(f"{quote(sanitize_text(k, 128), safe='')}=[redacted]"
                          for k, _ in parse_qsl(p.query, keep_blank_values=True))
        host = _canonical_host(p.hostname or "")
        port = p.port
        default = 443 if p.scheme.lower() == "https" else 80
        host = f"[{host}]" if ":" in host else host
        netloc = host if port in (None, default) else f"{host}:{port}"
        segments = []
        for segment in p.path.split("/"):
            if len(segment) >= 24 and re.fullmatch(r"[A-Za-z0-9_-]+", segment):
                segment = "[redacted]"
            segments.append(segment)
        return urlunsplit((p.scheme.lower(), netloc, "/".join(segments), query, ""))
    except (ValueError, ValidationError):
        return "(invalid URL)"


def _cookie_summary(raw: str) -> dict:
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0][:128] if parts else ""
    attrs = {}
    flags = set()
    for part in parts[1:]:
        k, sep, v = part.partition("=")
        if sep:
            attrs[k.strip().lower()] = v.strip()[:256]
        else:
            flags.add(k.strip().lower())
    return {"name": sanitize_text(name, 128), "secure": "secure" in flags,
            "httponly": "httponly" in flags, "samesite": attrs.get("samesite", ""),
            "path": attrs.get("path", ""), "domain": attrs.get("domain", ""),
            "value_recorded": False}


class WebsiteTools:
    def __init__(self, target: WebTarget, allowed_hosts: set[str], budget: AgentBudget,
                 *, allow_private_lab: bool = False, progress=None,
                 redaction_terms: list[str] | tuple[str, ...] = (),
                 user_agent: str = "", tls_probe=None):
        self.target = target
        self.allowed_hosts = set(allowed_hosts)
        self.budget = budget.clamp()
        self.allow_private_lab = allow_private_lab
        self.progress = progress or (lambda _msg: None)
        self.redaction_terms = list(redaction_terms or [])
        self.user_agent = sanitize_header_value(user_agent) or \
            f"CyberOps/{__version__} (+authorized-assessment)"
        self.tls_probe = tls_probe
        self.observations: list[dict] = []
        self.pages: dict[str, dict] = {}
        self.robots_disallow: list[str] = []
        self.sitemap_urls: list[str] = []
        self._obs_seq = 0
        self._finding_items: list[dict] = []
        self._response_cache: dict[str, dict] = {}
        self._last_request_at = 0.0

    def _rate_limit(self) -> None:
        delay = 0.2 - (time.monotonic() - self._last_request_at)
        if delay > 0:
            time.sleep(delay)
        self.budget.check_time()
        self._last_request_at = time.monotonic()

    def _record(self, tool: str, url: str, data: dict) -> dict:
        self._obs_seq += 1
        data = redact_obj(data, self.redaction_terms) if self.redaction_terms else data
        item = {"id": f"obs-{self._obs_seq:04d}", "tool": tool,
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "url": _safe_display_url(url), "data": data}
        item["sha256"] = hashlib.sha256(json.dumps(item, sort_keys=True, separators=(",", ":"),
                                                   ensure_ascii=False).encode()).hexdigest()
        self.observations.append(item)
        self.progress(f"Evidence {item['id']} recorded for {tool}.")
        return item

    def _fetch(self, url: str, *, html_parse: bool = True) -> dict:
        candidate = _validate_url(url, self.target, self.allowed_hosts, self.allow_private_lab)
        if candidate.query:
            raise ValidationError("query-bearing links are inventoried but not fetched to avoid triggering state changes")
        if _likely_state_changing_get(candidate.path):
            raise ValidationError("likely state-changing GET route was inventoried but not fetched")
        if candidate.url in self._response_cache:
            return self._response_cache[candidate.url]
        self.budget.check_time()
        if self.budget.http_requests_used >= self.budget.max_http_requests:
            raise ToolError("HTTP request budget exhausted")
        current = candidate
        redirects = []
        body = b""
        final_headers: list[tuple[str, str]] = []
        cookies: list[dict] = []
        status = 0
        for hop in range(4):
            self._rate_limit()
            ips = _resolve_origin(current.hostname, current.port, self.allow_private_lab,
                                  timeout=self.budget.request_timeout_seconds)
            if self.budget.http_requests_used >= self.budget.max_http_requests:
                raise ToolError("HTTP request budget exhausted")
            self.budget.http_requests_used += 1
            ip = ips[0]
            sock = None
            conn = None
            try:
                sock = socket.create_connection((ip, current.port), timeout=self.budget.request_timeout_seconds)
                sock.settimeout(self.budget.request_timeout_seconds)
                tls_verified = True
                if current.scheme == "https":
                    local = ipaddress.ip_address(ip).is_loopback and self.allow_private_lab
                    ctx = ssl._create_unverified_context() if local else ssl.create_default_context()
                    tls_verified = not local
                    sock = ctx.wrap_socket(sock, server_hostname=current.hostname)
                conn = http.client.HTTPConnection(current.hostname, current.port,
                                                  timeout=self.budget.request_timeout_seconds)
                conn.sock = sock
                path = current.path or "/"
                conn.putrequest("GET", path, skip_host=True)
                host_header = f"[{current.hostname}]" if ":" in current.hostname else current.hostname
                default_port = 443 if current.scheme == "https" else 80
                if current.port != default_port:
                    host_header += f":{current.port}"
                conn.putheader("Host", host_header)
                conn.putheader("User-Agent", self.user_agent)
                conn.putheader("Accept", "text/html,application/json,application/javascript,*/*;q=0.2")
                conn.putheader("Accept-Encoding", "identity")
                conn.putheader("Connection", "close")
                conn.endheaders()
                response = conn.getresponse()
                status = int(response.status)
                raw_headers = response.getheaders()
                location = next((v for k, v in raw_headers if k.lower() == "location"), "")
                if status in (301, 302, 303, 307, 308) and location:
                    next_url = urljoin(current.url, location)
                    next_target = _validate_url(next_url, self.target, self.allowed_hosts,
                                               self.allow_private_lab)
                    if next_target.query:
                        raise ValidationError("redirects containing a query are inventoried but not followed")
                    if _likely_state_changing_get(next_target.path):
                        raise ValidationError("redirect to a likely state-changing GET route refused")
                    redirects.append({"status": status, "to": _safe_display_url(next_target.url)})
                    if hop >= 2:
                        raise ToolError("redirect limit (3) reached")
                    current = next_target
                    response.read(min(self.budget.max_response_bytes, 65536))
                    conn.close()
                    conn = None
                    continue
                body = response.read(self.budget.max_response_bytes + 1)
                if len(body) > self.budget.max_response_bytes:
                    body = body[:self.budget.max_response_bytes]
                    body_capped = True
                else:
                    body_capped = False
                final_headers = [(str(k), sanitize_text(v, 512)) for k, v in raw_headers]
                cookies = [_cookie_summary(v) for k, v in raw_headers if k.lower() == "set-cookie"]
                content_type = next((v for k, v in final_headers if k.lower() == "content-type"), "")
                if html_parse and ("html" in content_type.lower() or
                                   body.lstrip().lower().startswith((b"<!doctype html", b"<html"))):
                    parser = _PageParser()
                    try:
                        parser.feed(body.decode("utf-8", "replace"))
                    except Exception:
                        pass
                else:
                    parser = _PageParser()
                result = {"status": status, "url": current.url, "pinned_ip": ip,
                          "tls_verified": tls_verified, "headers": final_headers,
                          "cookies": cookies, "content_type": content_type,
                          "body_bytes": len(body), "body_capped": body_capped,
                          "body": body, "parser": parser, "redirects": redirects}
                self._response_cache[candidate.url] = result
                self._response_cache[current.url] = result
                return result
            except (OSError, ssl.SSLError, socket.timeout, http.client.HTTPException) as exc:
                raise ToolError(f"HTTP request failed ({type(exc).__name__})") from None
            finally:
                if conn is not None:
                    conn.close()
                elif sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
        raise ToolError("redirect chain produced no response")

    def _summarize_page(self, response: dict, url: str) -> dict:
        parser: _PageParser = response["parser"]
        links, query_names, external_hosts = [], set(), set()
        for raw in parser.links:
            absolute = urljoin(url, raw)
            try:
                parts = urlsplit(absolute)
                host = _canonical_host(parts.hostname or "")
            except (ValueError, ValidationError):
                continue
            if host not in self.allowed_hosts:
                if host:
                    external_hosts.add(host)
                continue
            normalized_path = posixpath.normpath(parts.path or "/")
            if (parts.path or "/").endswith("/") and not normalized_path.endswith("/"):
                normalized_path += "/"
            normalized = urlunsplit((parts.scheme.lower(), parts.netloc.lower(), normalized_path,
                                     parts.query, ""))
            for key, _ in parse_qsl(parts.query, keep_blank_values=True):
                query_names.add(sanitize_text(key, 128))
            if normalized not in links and len(links) < 200:
                links.append(normalized)
        scripts, external_script_hosts = [], set()
        for raw in parser.scripts:
            absolute = urljoin(url, raw)
            try:
                script_host = _canonical_host(urlsplit(absolute).hostname or "")
                if script_host in self.allowed_hosts:
                    scripts.append(absolute)
                elif script_host:
                    external_script_hosts.add(script_host)
            except (ValueError, ValidationError):
                continue
        forms = []
        for form in parser.forms[:50]:
            action = urljoin(url, form["action"] or url)
            try:
                _validate_url(action, self.target, self.allowed_hosts, self.allow_private_lab)
                forms.append({"action": _safe_display_url(action), "method": form["method"],
                              "inputs": form["inputs"][:40], "submitted": False})
            except ValidationError:
                forms.append({"action": _safe_display_url(action), "method": form["method"],
                              "inputs": form["inputs"][:40], "submitted": False,
                              "out_of_scope": True})
        safe_names = {"server", "x-powered-by", "strict-transport-security",
                      "content-security-policy", "content-security-policy-report-only",
                      "x-frame-options", "x-content-type-options", "referrer-policy",
                      "permissions-policy", "access-control-allow-origin",
                      "access-control-allow-credentials", "content-type", "cache-control",
                      "location"}
        safe_headers = []
        for key, value in response["headers"]:
            lower = key.lower()
            if lower not in safe_names:
                continue
            if lower == "location":
                value = _safe_display_url(urljoin(url, value))
            safe_headers.append([sanitize_text(key, 128), sanitize_text(value, 256)])
        return {"status": response["status"], "content_type": response["content_type"],
                "body_bytes": response["body_bytes"], "body_capped": response["body_capped"],
                "redirects": response["redirects"], "headers": safe_headers,
                "cookies": response["cookies"], "links": [_safe_display_url(x) for x in links],
                "script_urls": [_safe_display_url(x) for x in scripts], "forms": forms,
                "external_link_hosts": sorted(external_hosts),
                "external_script_hosts": sorted(external_script_hosts),
                "query_parameter_names": sorted(query_names),
                "pinned_ip": response["pinned_ip"], "tls_verified": response["tls_verified"]}

    def http_request(self, url: str) -> dict:
        candidate = _validate_url(url, self.target, self.allowed_hosts, self.allow_private_lab)
        requested_page_key = _safe_display_url(candidate.url)
        if requested_page_key not in self.pages and len(self.pages) >= self.budget.max_pages:
            raise ToolError("page budget exhausted")
        response = self._fetch(url)
        summary = self._summarize_page(response, response["url"])
        obs = self._record("http_request", response["url"], summary)
        page_key = _safe_display_url(response["url"])
        if page_key not in self.pages:
            self.pages[page_key] = {"url": page_key, "evidence_id": obs["id"], **summary}
            self.budget.pages_fetched = len(self.pages)
        return {"evidence_id": obs["id"], "summary": summary}

    def crawl_site(self, start_url: str, max_depth: int = 2, max_pages: int = 15) -> dict:
        max_depth = min(self.budget.max_crawl_depth, max(0, int(max_depth)))
        max_pages = min(self.budget.max_pages, max(1, int(max_pages)))
        start = _validate_url(start_url, self.target, self.allowed_hosts, self.allow_private_lab)
        if start.query:
            start = WebTarget(start.url, start.scheme, start.hostname, start.port, start.path, "")
        queue_items = deque([(start.url, 0)])
        visited: set[str] = set()
        discovered: set[str] = {start.url}
        for sitemap_url in self.sitemap_urls:
            try:
                candidate = _validate_url(sitemap_url, self.target, self.allowed_hosts, self.allow_private_lab)
            except ValidationError:
                continue
            if candidate.url not in discovered:
                discovered.add(candidate.url)
                queue_items.append((candidate.url, 1))
        errors: list[str] = []
        while queue_items and len(visited) < max_pages and len(self.pages) < self.budget.max_pages:
            self.budget.check_time()
            if self.budget.http_requests_used >= self.budget.max_http_requests:
                errors.append("HTTP request budget exhausted")
                break
            url, depth = queue_items.popleft()
            if url in visited:
                continue
            path = urlsplit(url).path or "/"
            if any(path.startswith(rule) for rule in self.robots_disallow if rule):
                continue
            try:
                response = self._fetch(url)
            except (ValidationError, ToolError) as exc:
                errors.append(f"{_safe_display_url(url)}: {sanitize_text(exc, 256)}")
                continue
            summary = self._summarize_page(response, response["url"])
            page_key = _safe_display_url(response["url"])
            obs = next((x for x in self.observations
                        if x["url"] == page_key and x["tool"] in ("http_request", "crawl_page")), None)
            if obs is None:
                obs = self._record("crawl_page", response["url"], summary)
            if page_key not in self.pages:
                if len(self.pages) >= self.budget.max_pages:
                    errors.append("page budget exhausted")
                    break
                self.pages[page_key] = {"url": page_key, "evidence_id": obs["id"], **summary}
                self.budget.pages_fetched = len(self.pages)
            visited.add(url)
            if depth < max_depth:
                for found in summary["links"]:
                    if "[redacted]" in found:
                        discovered.add(found)
                        continue
                    if found not in discovered:
                        discovered.add(found)
                        if len(discovered) <= max_pages * 4:
                            queue_items.append((found, depth + 1))
            self.progress(f"Crawl progress: {len(visited)}/{max_pages} pages fetched; {len(discovered)} routes discovered.")
        result = {"pages": list(self.pages.values()), "routes_discovered": sorted(discovered)[:max_pages * 4],
                  "pages_fetched": len(visited), "routes_discovered_count": len(discovered),
                  "http_requests_used": self.budget.http_requests_used,
                  "remaining_http_budget": self.budget.max_http_requests - self.budget.http_requests_used,
                  "max_depth": max_depth, "max_pages": max_pages, "errors": errors[:50]}
        evidence = self._record("crawl_site", start.url,
                                {k: v for k, v in result.items() if k != "pages"} |
                                {"page_evidence_ids": [x["evidence_id"] for x in result["pages"]]})
        result["evidence_id"] = evidence["id"]
        self.progress(f"Crawl completed: {len(visited)} pages fetched; {len(discovered)} same-origin routes discovered.")
        return result

    def inspect_robots_sitemap(self) -> dict:
        root = f"{self.target.scheme}://{self.target.hostname}"
        if self.target.port not in (80, 443):
            root += f":{self.target.port}"
        outputs = {}
        sitemap_links = []
        for name in ("robots.txt", "sitemap.xml"):
            url = root + "/" + name
            if self.budget.http_requests_used >= self.budget.max_http_requests:
                outputs[name] = {"status": "not_checked", "reason": "HTTP request budget exhausted"}
                continue
            try:
                response = self._fetch(url, html_parse=False)
                body = response["body"].decode("utf-8", "replace")
                safe_headers = [[k, v] for k, v in response["headers"] if k.lower() != "set-cookie"]
                if name == "robots.txt":
                    rules = []
                    active = False
                    for line in body.splitlines()[:5000]:
                        key, sep, value = line.partition(":")
                        if not sep:
                            continue
                        key, value = key.strip().lower(), value.strip()
                        if key == "user-agent":
                            active = value == "*"
                        elif active and key == "disallow" and value.startswith("/"):
                            rules.append(value[:512])
                        elif key == "sitemap" and value:
                            sitemap_links.append(_safe_display_url(urljoin(url, value)))
                    self.robots_disallow = rules
                    data = {"rules_disallow": rules[:100], "sitemaps": sitemap_links[:20]}
                else:
                    parser = re.findall(r"<loc>\s*(.*?)\s*</loc>", body[:self.budget.max_response_bytes], re.I | re.S)
                    sitemap_links.extend(_safe_display_url(urljoin(url, x.strip())) for x in parser[:100])
                    for location in parser[:100]:
                        try:
                            candidate = _validate_url(urljoin(url, location.strip()), self.target,
                                                      self.allowed_hosts, self.allow_private_lab)
                            safe_url = _safe_display_url(candidate.url)
                            if safe_url not in self.sitemap_urls:
                                self.sitemap_urls.append(safe_url)
                        except ValidationError:
                            continue
                    data = {"locations": sitemap_links[:100], "locations_count": len(parser)}
                data.update({"http_status": response["status"], "headers": safe_headers,
                             "body_bytes": response["body_bytes"], "body_capped": response["body_capped"]})
                evidence = self._record("inspect_robots_sitemap", url, data)
                outputs[name] = {"evidence_id": evidence["id"], **data}
            except (ToolError, ValidationError) as exc:
                outputs[name] = {"error": sanitize_text(exc, 256)}
        return {"robots": outputs.get("robots.txt"), "sitemap": outputs.get("sitemap.xml"),
                "sitemap_urls": list(dict.fromkeys(sitemap_links))[:100],
                "robots_disallow": self.robots_disallow}

    def inspect_javascript(self, url: str) -> dict:
        candidate = _validate_url(url, self.target, self.allowed_hosts, self.allow_private_lab)
        if candidate.query:
            raise ValidationError("JavaScript URL query is not fetched")
        response = self._fetch(candidate.url, html_parse=False)
        text = response["body"].decode("utf-8", "replace")
        route_pattern = re.compile(r"""(?:['"])((?:/|https?://)[^'"\s<>]{1,300})(?:['"])""")
        routes = []
        rejected = 0
        for match in route_pattern.finditer(text[:self.budget.max_response_bytes]):
            value = match.group(1)
            if not _plausible_js_reference(value):
                rejected += 1
                continue
            if value.startswith("/"):
                value = urljoin(candidate.url, value)
            try:
                parsed = _validate_url(value, self.target, self.allowed_hosts, self.allow_private_lab)
                display = _safe_display_url(parsed.url)
            except ValidationError:
                continue
            if display not in routes:
                routes.append(display)
            if len(routes) >= 200:
                break
        data = {"http_status": response["status"], "content_type": response["content_type"],
                "body_bytes": response["body_bytes"], "body_capped": response["body_capped"],
                "same_origin_route_references": routes,
                "rejected_route_candidates": rejected, "script_executed": False}
        evidence = self._record("inspect_javascript", response["url"], data)
        self.progress(f"Static JavaScript inspection found {len(routes)} same-origin route references.")
        return {"evidence_id": evidence["id"], **data}

    def inspect_openapi(self) -> dict:
        root = f"{self.target.scheme}://{self.target.hostname}"
        if self.target.port not in (80, 443):
            root += f":{self.target.port}"
        candidates = ["/openapi.json", "/swagger.json", "/api/openapi.json", "/api-docs"]
        result = {"candidates_checked": [], "specification": None, "api_routes": []}
        for path in candidates:
            if self.budget.http_requests_used >= self.budget.max_http_requests:
                break
            url = root + path
            try:
                response = self._fetch(url, html_parse=False)
            except (ToolError, ValidationError) as exc:
                result["candidates_checked"].append({"path": path, "error": sanitize_text(exc, 160)})
                continue
            result["candidates_checked"].append({"path": path, "status": response["status"]})
            if response["status"] != 200:
                continue
            try:
                doc = json.loads(response["body"].decode("utf-8", "replace"))
            except (ValueError, UnicodeDecodeError):
                continue
            paths = doc.get("paths") if isinstance(doc, dict) else None
            if isinstance(paths, dict):
                routes = []
                for route, operations in list(paths.items())[:300]:
                    if isinstance(route, str):
                        methods = sorted(k.upper() for k in operations if k.lower() in
                                         {"get", "post", "put", "patch", "delete", "options", "head"}) if isinstance(operations, dict) else []
                        routes.append({"path": route[:512], "methods_documented": methods})
                data = {"version": sanitize_text((doc.get("info") or {}).get("version", ""), 64),
                        "route_count": len(paths), "routes": routes,
                        "servers_count": len(doc.get("servers", [])) if isinstance(doc.get("servers"), list) else 0,
                        "operations_executed": False}
                evidence = self._record("inspect_openapi", url, data)
                result.update({"specification": path, "evidence_id": evidence["id"],
                               "api_routes": routes, "route_count": len(paths)})
                self.progress(f"OpenAPI specification found: {len(routes)} routes documented; no operations executed.")
                break
        if not result.get("evidence_id"):
            evidence = self._record("inspect_openapi", root + "/openapi.json",
                                    {"found": False, "candidates_checked": result["candidates_checked"],
                                     "operations_executed": False})
            result["evidence_id"] = evidence["id"]
            self.progress("No public OpenAPI specification found at the checked common paths.")
        return result

    def lookup_dns(self) -> dict:
        addresses = _resolve_origin(self.target.hostname, self.target.port, self.allow_private_lab,
                                    timeout=self.budget.request_timeout_seconds)
        records: dict[str, list[str]] = {"A/AAAA": addresses}
        not_checked = []
        errors = []
        try:
            from ..tools.executor import ToolExecutor
            from ..tools.passive_recon import make_dig_dns
            executor = ToolExecutor()
            try:
                executor.register_binary("dig", "dig", version_args=("-v",))
            except ToolError:
                pass
            if ":" not in self.target.hostname and not self.target.hostname.replace(".", "").isdigit():
                dns_fn = make_dig_dns(executor, min(5.0, self.budget.request_timeout_seconds))
                for record_type in ("CNAME", "MX", "NS", "SOA", "TXT", "CAA"):
                    self.budget.check_time()
                    if "dig" not in executor.registered:
                        not_checked.append(f"{record_type}: dig unavailable (A/AAAA used system resolver)")
                        continue
                    try:
                        records[record_type] = [sanitize_text(v, 512) for v in dns_fn(
                            self.target.hostname, record_type)[:20]]
                    except Exception as exc:
                        records[record_type] = []
                        errors.append(f"{record_type}: {type(exc).__name__}")
                self.budget.check_time()
                try:
                    records["DMARC_TXT"] = [sanitize_text(v, 512) for v in dns_fn(
                        f"_dmarc.{self.target.hostname}", "TXT")[:10]]
                except Exception as exc:
                    records["DMARC_TXT"] = []
                    errors.append(f"DMARC_TXT: {type(exc).__name__}")
            else:
                not_checked.append("CNAME, MX, NS, SOA, TXT, CAA, and DMARC: not applicable to an IP literal")
        except (OSError, ToolError, ValidationError) as exc:
            errors.append(f"DNS records: {sanitize_text(exc, 160)}")
        data = {"hostname": self.target.hostname, "addresses": addresses,
                "resolution_method": "system resolver plus fixed allowlisted dig queries when available",
                "dns_records": records, "not_checked": not_checked, "errors": errors}
        item = self._record("lookup_dns", self.target.url, data)
        return {"evidence_id": item["id"], **data}

    def inspect_tls(self) -> dict:
        if self.target.scheme != "https":
            return {"status": "not_applicable", "reason": "target origin uses HTTP"}
        self.budget.check_time()
        self._rate_limit()
        ips = _resolve_origin(self.target.hostname, self.target.port, self.allow_private_lab,
                              timeout=self.budget.request_timeout_seconds)
        ip = ips[0]
        local = ipaddress.ip_address(ip).is_loopback and self.allow_private_lab
        # Reuse the bounded TLS analyzer: one certificate handshake, an
        # optional system-roots validation handshake, and protocol-floor
        # probes. Cap its aggregate timeout by the remaining assessment time.
        remaining = self.budget.max_duration_seconds - (time.monotonic() - self.budget.started_monotonic)
        if remaining <= 0:
            raise ToolError("assessment duration budget exhausted before TLS inspection")
        handshake_budget = min(6, max(1, int(remaining)))
        per_handshake_timeout = min(
            self.budget.request_timeout_seconds,
            max(0.1, remaining / handshake_budget),
        )
        from ..config import Settings
        from ..tools.tls_analysis import TlsAnalysisTool
        from ..validation.target import ValidatedTarget

        try:
            ipaddress.ip_address(self.target.hostname)
            is_ip_literal = True
        except ValueError:
            literal = None
            is_ip_literal = False
        validated = ValidatedTarget(
            as_supplied=self.target.url,
            hostname=self.target.hostname,
            is_ip_literal=is_ip_literal,
            port=self.target.port,
            path=self.target.path or "/",
            had_trailing_dot=False,
            had_punycode=False,
            scheme_supplied=self.target.scheme,
        )
        tls_settings = Settings(
            http_timeout_seconds=per_handshake_timeout,
            tls_handshake_budget=handshake_budget,
            allow_private_lab_targets=bool(local),
        )
        analysis = TlsAnalysisTool(tls_settings, probe=self.tls_probe).run(validated, [ip])
        data = {"pinned_ip": ip, **analysis["result"]}
        item = self._record("inspect_tls", self.target.url, data)
        findings = []
        for finding in analysis["findings"]:
            row = finding.to_dict()
            row.update({"confidence": "high", "classification": "confirmed_observation",
                        "evidence_ids": [item["id"]], "affected_url": _safe_display_url(self.target.url),
                        "impact": row.get("rationale", "Deterministic TLS catalogue observation."),
                        "detection_method": "Bounded TLS handshake and deterministic certificate/protocol catalogue",
                        "skill": "tls-security-analysis"})
            self._finding_items.append(row)
            findings.append(row)
        return {"evidence_id": item["id"], **data, "findings": findings}

    def analyze_security_config(self, evidence_id: str) -> dict:
        item = next((x for x in self.observations if x["id"] == evidence_id), None)
        if not item or item["tool"] not in ("http_request", "crawl_page"):
            raise ValidationError("evidence_id must identify an actual HTTP response observation")
        from ..tools.catalogues import http_catalogue
        data = item["data"]
        status = int(data.get("status", 0))
        headers = [tuple(h) for h in data.get("headers", []) if isinstance(h, list) and len(h) == 2]
        for cookie in data.get("cookies", []):
            attrs = [f"{cookie.get('name', 'cookie')}=<redacted>"]
            for key, value in (("Path", cookie.get("path")), ("Domain", cookie.get("domain")),
                               ("SameSite", cookie.get("samesite"))):
                if value:
                    attrs.append(f"{key}={value}")
            if cookie.get("secure"):
                attrs.append("Secure")
            if cookie.get("httponly"):
                attrs.append("HttpOnly")
            headers.append(("Set-Cookie", "; ".join(attrs)))
        checks, findings = http_catalogue(status, headers)
        if urlsplit(item["url"]).scheme != "https":
            checks = [x for x in checks if x.get("check") not in ("hsts_present", "hsts_max_age",
                                                                    "hsts_includesubdomains")]
            checks.append({"check": "hsts_present", "status": "not_applicable",
                           "observed": "origin uses HTTP", "expected": "HTTPS response required"})
            findings = [x for x in findings if not x.check.startswith("hsts_")]
        findings_out = []
        for finding in findings:
            row = finding.to_dict()
            row.update({"confidence": "high", "classification": "confirmed_observation",
                        "evidence_ids": [evidence_id], "affected_url": item["url"],
                        "impact": "The observed hardening gap may increase exposure to the specific risk described by this check; it is not proof of exploitability.",
                        "detection_method": "Deterministic HTTP security catalogue over recorded response headers and cookie attributes",
                        "skill": "http-security-analysis"})
            self._finding_items.append(row)
            findings_out.append(row)
        result = {"evidence_id": evidence_id, "checks": checks, "findings": findings_out,
                  "cookie_values_recorded": False}
        obs = self._record("analyze_security_config", item["url"], result)
        result["evidence_id_analysis"] = obs["id"]
        self.progress(f"Deterministic HTTP analysis recorded {len(findings_out)} observations.")
        return result

    def record_potential_finding(self, title: str, severity: str, confidence: str,
                                 evidence_ids: list[str], explanation: str,
                                 remediation: str = "", *, skill_id: str,
                                 impact: str) -> dict:
        evidence_by_id = {x["id"]: x for x in self.observations}
        evidence_ids = list(dict.fromkeys(evidence_ids))
        allowed_evidence_tools = {"http_request", "crawl_page", "lookup_dns", "inspect_tls",
                                  "inspect_javascript", "inspect_openapi", "inspect_robots_sitemap", "crawl_site",
                                  "analyze_security_config"}
        if (not evidence_ids or any(x not in evidence_by_id for x in evidence_ids)
                or any(evidence_by_id[x]["tool"] not in allowed_evidence_tools for x in evidence_ids)):
            raise ValidationError("a potential finding must cite real assessment evidence, not errors or scope records")
        if severity not in ("Critical", "High", "Medium", "Low", "Informational"):
            raise ValidationError("invalid finding severity")
        if confidence not in ("high", "medium", "low"):
            raise ValidationError("invalid confidence")
        if not skill_id or len(skill_id) > 64:
            raise ValidationError("a potential finding must identify its responsible skill")
        finding = {"title": sanitize_text(title, 256), "severity": severity,
                   "confidence": confidence, "classification": "potential_model_interpretation",
                   "evidence_ids": evidence_ids,
                   "explanation": sanitize_text(explanation, 1500),
                   "remediation": sanitize_text(remediation, 1000),
                   "impact": sanitize_text(impact, 1000),
                   "affected_url": evidence_by_id[evidence_ids[0]]["url"],
                   "detection_method": "OmniRoute interpretation of cited CyberOps observations",
                   "skill": skill_id}
        self._finding_items.append(finding)
        item = self._record("record_potential_finding", finding["affected_url"], finding)
        return {"accepted": True, "classification": finding["classification"],
                "evidence_id": item["id"], "finding": finding}

    def all_findings(self) -> list[dict]:
        return list(self._finding_items)
