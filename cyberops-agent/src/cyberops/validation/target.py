"""Strict target parsing + resolution checks, before ANY network contact.

Implements SECURITYCAPABILITIES §2:
- https only for Tier-2 (http accepted only as input to be upgraded/recorded);
  explicit port must be 443 (absent = 443).
- Rejects credentials-in-URL, fragments, userinfo, whitespace/control chars,
  shell metacharacters, and leading '-' (argument injection).
- Resolves, then refuses private/reserved/loopback/link-local (incl. cloud
  metadata 169.254.0.0/16), CGNAT, multicast, unspecified — unless the
  explicit lab opt-in is set (loopback lab servers only effectively).
- The resolved address is returned so callers pin it for the connection
  (DNS-rebinding defence) and re-validate per redirect hop.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from ..errors import ValidationError

_BLOCKED_NETS = [
    ipaddress.ip_network(c)
    for c in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
        "192.88.99.0/24", "192.168.0.0/16", "198.51.100.0/24",
        "198.18.0.0/15", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        "::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32",
        "2001:10::/28", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
    )
]
_FORBIDDEN_CHARS = set(" \t\r\n<>\"'`$|&;(){}[]\\*?!~#@^=")  # '@' checked separately too


@dataclass
class ValidatedTarget:
    as_supplied: str
    hostname: str  # IDNA-encoded, lower-case, no trailing dot
    is_ip_literal: bool
    port: int
    path: str  # "/" or the single user-supplied path (Tier-2 HTTP only)
    had_trailing_dot: bool
    had_punycode: bool
    scheme_supplied: str  # "https" | "http" | "" (bare host)

    def https_url(self) -> str:
        host = f"[{self.hostname}]" if ":" in self.hostname else self.hostname
        path = self.path if self.path.startswith("/") else "/" + self.path
        return f"https://{host}{path}"

    def apex_domain(self) -> str:
        return self.hostname


def _embedded_ipv4s(ip) -> list:
    """IPv4 addresses embedded in IPv6 transition mechanisms (V-18).

    ::ffff:a.b.c.d (v4-mapped), 2002::/16 (6to4), 2001::/32 (Teredo server
    and client). The embedded address is what the connection ultimately
    reaches, so it must pass the same blocked-destination checks as the
    outer IPv6 address — otherwise ::ffff:169.254.169.254 sails through
    the lab opt-in while the dotted form is refused.
    """
    if ip.version != 6:
        return []
    out = []
    mapped = ip.ipv4_mapped
    if mapped is not None:
        out.append(mapped)
    sixtofour = ip.sixtofour
    if sixtofour is not None:
        out.append(sixtofour)
    teredo = ip.teredo
    if teredo is not None:
        out.extend(teredo)
    # NAT64 (RFC 6052): well-known prefix 64:ff9b::/96 embeds IPv4 in the
    # last 32 bits; local-use prefix 64:ff9b:1::/48 embeds it in bits 48-79
    # (packed bytes 6-9) — e.g. 64:ff9b:1:a9fe:a9fe:: encodes
    # 169.254.169.254. Both must be checked recursively (V-18 residual):
    # the /48 prefix is is_private, so without this the lab opt-in allowed
    # metadata addresses encoded this way.
    if ip in ipaddress.ip_network("64:ff9b:1::/48"):
        out.append(ipaddress.IPv4Address(ip.packed[6:10]))
    elif ip in ipaddress.ip_network("64:ff9b::/96"):
        out.append(ipaddress.IPv4Address(ip.packed[12:16]))
    return out


def _single_blocked(addr, allow_private_lab: bool) -> bool:
    if any(addr in net for net in _BLOCKED_NETS if net.version == addr.version):
        # Lab opt-in permits loopback/private only — never metadata/link-local
        # or multicast even then, so a prompt can never steer us at 169.254.x.
        # Unspecified (0.0.0.0/::) is never a legitimate lab destination either.
        if allow_private_lab and (addr.is_loopback or addr.is_private) \
                and not addr.is_link_local and not addr.is_multicast \
                and not addr.is_unspecified \
                and str(addr) != "169.254.169.254":
            return False
        return True
    if not addr.is_global:  # defence in depth across Python versions
        if allow_private_lab and (addr.is_loopback or addr.is_private) \
                and not addr.is_unspecified:
            return False
        return True
    return False


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
                   allow_private_lab: bool) -> bool:
    if _single_blocked(ip, allow_private_lab):
        return True
    # Embedded IPv4 (mapped/6to4/Teredo) must pass the same checks (V-18).
    return any(_single_blocked(emb, allow_private_lab)
               for emb in _embedded_ipv4s(ip))


def parse_target(raw: str, *, allow_path: bool = False) -> ValidatedTarget:
    """Parse without touching the network. Pure validation."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValidationError("target is empty")
    supplied = raw.strip()
    if supplied.startswith("-"):
        raise ValidationError("target must not start with '-' (argument-injection guard)")
    if any(ord(c) < 32 or ord(c) == 127 for c in supplied):
        raise ValidationError("target contains control characters")
    scan = supplied.replace("://", "").replace("@", ":")
    import re as _re
    scan = _re.sub(r"\[[0-9a-fA-F:]+\]", "ip6literal", scan)  # brackets legal only for IPv6 literals
    if any(c in _FORBIDDEN_CHARS for c in scan):
        bad = [c for c in scan if c in _FORBIDDEN_CHARS and c != "@"]
        if bad:
            raise ValidationError(f"target contains forbidden character(s): {sorted(set(bad))}")

    scheme = ""
    rest = supplied
    if "://" in supplied:
        scheme, rest = supplied.split("://", 1)
        scheme = scheme.lower()
        if scheme not in ("https", "http"):
            raise ValidationError(f"scheme {scheme!r} not allowed in phase 1 (https only; http accepted to record the upgrade)")
    if "#" in rest:
        raise ValidationError("URL fragments are not allowed in a target")
    if "@" in rest.split("/")[0]:
        raise ValidationError("credentials/userinfo in the target URL are not allowed")
    if "?" in rest:
        raise ValidationError("query strings are not allowed in a target (record them as out of scope)")

    authority, _, path_tail = rest.partition("/")
    if not authority:
        raise ValidationError("target has no host")
    had_trailing_dot = authority.endswith(".")
    host_part = authority[:-1] if had_trailing_dot else authority

    is_ip_literal = False
    port = 443
    hostname = host_part
    if host_part.startswith("["):  # IPv6 literal, optionally [host]:port
        end = host_part.find("]")
        if end == -1:
            raise ValidationError("malformed IPv6 literal")
        hostname = host_part[1:end]
        is_ip_literal = True
        tail = host_part[end + 1:]
        if tail:
            if not tail.startswith(":") or not tail[1:].isdigit():
                raise ValidationError("malformed port after IPv6 literal")
            port = int(tail[1:])
            if port != 443:
                raise ValidationError("phase 1 allows port 443 only (explicit non-443 ports refused)")
    elif ":" in host_part:
        hostname, _, port_str = host_part.rpartition(":")
        if not port_str.isdigit():
            raise ValidationError("port must be numeric")
        port = int(port_str)
        if port != 443:
            raise ValidationError("phase 1 allows port 443 only (explicit non-443 ports refused)")
    if not hostname:
        raise ValidationError("target host is empty")
    if any(ord(c) > 126 for c in hostname):
        try:
            hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValidationError(f"hostname is not IDNA-encodable: {exc}") from exc
    hostname = hostname.lower()
    had_punycode = any(label.startswith("xn--") for label in hostname.split("."))
    if not is_ip_literal:
        try:
            ipaddress.ip_address(hostname)
            is_ip_literal = True
        except ValueError:
            pass
    if not is_ip_literal:
        labels = hostname.split(".")
        # V-17: reject non-canonical numeric IPv4 forms (2130706433,
        # 0177.0.0.1, 0x7f.0.0.1, 127.1, 0x7f000001). Resolvers differ on
        # these across stacks; canonical literals were handled above, so
        # any all-numeric/hex label set here is an obfuscated IP form.
        def _numeric_label(lab: str) -> bool:
            low = lab.lower()
            return low.isdigit() or (
                low.startswith("0x") and len(low) > 2
                and all(c in "0123456789abcdef" for c in low[2:]))
        if all(_numeric_label(l) for l in labels):
            raise ValidationError(
                f"non-canonical numeric IP form rejected: {hostname!r} "
                "(use canonical dotted-quad or a hostname)")
        if len(labels) < 1 or any(not _valid_label(l) for l in labels):
            raise ValidationError(f"hostname labels are invalid: {hostname!r}")
        if len(hostname) > 253:
            raise ValidationError("hostname too long")

    path = "/"
    if path_tail:
        if not allow_path:
            raise ValidationError("a URL path is only allowed for the http-security capability")
        if any(c in _FORBIDDEN_CHARS or c in "?#" for c in path_tail):
            raise ValidationError("path contains forbidden characters")
        path = "/" + path_tail
    return ValidatedTarget(
        as_supplied=supplied, hostname=hostname, is_ip_literal=is_ip_literal,
        port=port, path=path, had_trailing_dot=had_trailing_dot,
        had_punycode=had_punycode, scheme_supplied=scheme,
    )


def _valid_label(label: str) -> bool:
    return 1 <= len(label) <= 63 and all(c.isalnum() or c == "-" for c in label) \
        and not label.startswith("-") and not label.endswith("-")


def resolve_and_check(target: ValidatedTarget, *, allow_private_lab: bool = False,
                      resolver=None) -> list[str]:
    """Resolve and refuse blocked destinations. Returns pinned addresses.

    `resolver(host, port) -> list[str]` is injectable for tests; the default
    uses socket.getaddrinfo. For IP literals no resolution occurs.
    """
    if target.is_ip_literal:
        candidates = [target.hostname]
    elif resolver is not None:
        candidates = list(resolver(target.hostname, target.port))
    else:
        infos = socket.getaddrinfo(target.hostname, target.port, proto=socket.IPPROTO_TCP)
        candidates = sorted({info[4][0] for info in infos})
    if not candidates:
        raise ValidationError(f"could not resolve {target.hostname!r}: no addresses")
    checked: list[str] = []
    for cand in candidates:
        try:
            ip = ipaddress.ip_address(cand)
        except ValueError as exc:
            raise ValidationError(f"resolver returned invalid address {cand!r}") from exc
        if _is_blocked_ip(ip, allow_private_lab):
            raise ValidationError(
                f"refusing blocked destination {cand} for {target.hostname!r} "
                "(private/reserved/loopback/link-local/metadata); "
                "lab targets require the explicit --allow-private-lab opt-in")
        checked.append(str(ip))
    return checked
