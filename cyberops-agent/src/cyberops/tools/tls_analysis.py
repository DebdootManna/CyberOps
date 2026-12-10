"""TLS security analysis — Tier 2, budgeted ordinary handshakes (§6).

Ordinary handshakes only: one unverified handshake to extract the presented
certificate, one system-roots handshake to record validation, then a
minimum-version floor probe per TLS version. Every handshake is counted
against the budget. No oracle/exploit payloads exist in this module.
Key/signature details come from a small stdlib DER parser over the presented
certificate (getpeercert lacks them) — no openssl subprocess, no version skew.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
from datetime import datetime, timezone

from ..config import Settings
from ..errors import ToolError
from ..sanitize import sanitize_text
from ..validation.target import ValidatedTarget
from .catalogues import tls_catalogue

_VERSIONS = {
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1": ssl.TLSVersion.TLSv1,
}
_OID_NAMES = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.2.840.10045.2.1": "ECPublicKey",
    "1.2.840.113549.1.1.1": "RSA",
}
_CURVES = {"1.2.840.10045.3.1.7": 256, "1.3.132.0.34": 384, "1.3.132.0.35": 521}


class TlsProbeFailure(ToolError):
    """A TLS probe failure with an explicit, conservative classification."""

    def __init__(self, message: str, *, kind: str):
        super().__init__(message)
        self.kind = kind


# -- minimal DER reader -------------------------------------------------------
def _read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise ValueError("truncated DER")
    first = data[pos]
    pos += 1
    if first & 0x80:
        n = first & 0x7F
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    else:
        length = first
    return tag, data[pos:pos + length], pos + length


def _children(content: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(content):
        tag, value, pos = _read_tlv(content, pos)
        out.append((tag, value))
    return out


def _decode_oid(content: bytes) -> str:
    if not content:
        return ""
    parts = [content[0] // 40, content[0] % 40]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def parse_cert_der(der: bytes) -> dict:
    """Extract signature algorithm + public-key type/size from a DER cert."""
    info: dict = {"signature_algorithm": "", "key": {"type": "", "bits": 0}}
    try:
        _tag, cert_content, _ = _read_tlv(der, 0)
        cert_parts = _children(cert_content)
        tbs = _children(cert_parts[0][1])
        idx = 1 if tbs and tbs[0][0] == 0xA0 else 0  # skip [0] version
        sig_alg_seq = _children(tbs[idx + 1][1])
        sig_oid = _decode_oid(sig_alg_seq[0][1]) if sig_alg_seq else ""
        info["signature_algorithm"] = _OID_NAMES.get(sig_oid, sig_oid)
        spki = _children(tbs[idx + 5][1])  # serial, sigalg, issuer, validity, subject, spki
        key_alg = _children(spki[0][1])
        key_oid = _decode_oid(key_alg[0][1]) if key_alg else ""
        bit_string = spki[1][1]
        key_bytes = bit_string[1:] if bit_string else b""  # skip unused-bits byte
        if key_oid == "1.2.840.113549.1.1.1":  # RSA
            rsa_parts = _children(_children(key_bytes)[0][1]) if key_bytes else []
            modulus = rsa_parts[0][1] if rsa_parts else b""
            bits = int.from_bytes(modulus, "big").bit_length() if modulus else 0
            info["key"] = {"type": "RSA", "bits": bits}
        elif key_oid == "1.2.840.10045.2.1":  # EC
            curve_oid = _decode_oid(key_alg[1][1]) if len(key_alg) > 1 else ""
            info["key"] = {"type": "EC", "bits": _CURVES.get(curve_oid, 0)}
        else:
            info["key"] = {"type": _OID_NAMES.get(key_oid, "unknown"), "bits": 0}
    except Exception:
        pass  # key/sig fields stay empty -> reported as not checked, never guessed
    return info


def _parse_cert_time(value: str) -> datetime | None:
    try:
        return datetime.strptime(" ".join(value.split()), "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _name_in_san(hostname: str, san: list) -> bool:
    is_ip = ":" in hostname or hostname.replace(".", "").isdigit()
    for kind, value in san:
        if is_ip and kind == "IP Address" and value.lower() == hostname.lower():
            return True
        if not is_ip and kind == "DNS":
            v = value.lower()
            if v == hostname.lower():
                return True
            if v.startswith("*.") and hostname.lower().endswith(v[1:]) \
                    and hostname.lower().count(".") == v.count("."):
                return True
    return False


def decode_cert_dict(der: bytes) -> dict:
    """Decode a DER cert to the getpeercert()-style dict.

    Needed because getpeercert() returns {} on unverified connections, while
    the binary form is always available. Uses stdlib's test decoder over a
    temp file; returns {} (never guesses) on any failure.
    """
    if not der:
        return {}
    try:
        import base64
        import tempfile
        # _test_decode_cert expects PEM; wrap the DER accordingly.
        pem = (b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der)
               + b"-----END CERTIFICATE-----\n")
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=True) as fh:
            fh.write(pem)
            fh.flush()
            return ssl._ssl._test_decode_cert(fh.name) or {}
    except Exception:
        return {}


def default_probe(ip: str, hostname: str, port: int, min_version: str | None,
                  max_version: str | None, verify: bool, timeout: float) -> dict:
    raw = None
    try:
        ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
        if min_version:
            ctx.minimum_version = _VERSIONS[min_version]
        if max_version:
            ctx.maximum_version = _VERSIONS[max_version]
        if min_version in ("TLSv1.1", "TLSv1"):
            try:
                ctx.set_ciphers("DEFAULT@SECLEVEL=1")
            except ssl.SSLError:
                pass
        raw = socket.create_connection((ip, port), timeout=timeout)
        raw.settimeout(timeout)
        with ctx.wrap_socket(raw, server_hostname=hostname) as sock:
            cert = sock.getpeercert(binary_form=True)
            # getpeercert() is {} unless the handshake was verified — decode DER always.
            decoded = decode_cert_dict(cert) or sock.getpeercert() or {}
            key_info = parse_cert_der(cert) if cert else {"signature_algorithm": "", "key": {"type": "", "bits": 0}}
            cipher = sock.cipher()
            return {
                "version": sock.version(), "cipher": cipher[0] if cipher else "",
                "alpn": sock.selected_alpn_protocol(),
                "cert_der_sha256": __import__("hashlib").sha256(cert).hexdigest() if cert else "",
                "cert": {
                    "subject": sanitize_text(str(decoded.get("subject", "")), 256),
                    "issuer": sanitize_text(str(decoded.get("issuer", "")), 256),
                    "san": [[str(k), sanitize_text(str(v), 256)] for k, v in decoded.get("subjectAltName", [])],
                    "not_before": decoded.get("notBefore", ""), "not_after": decoded.get("notAfter", ""),
                    **key_info,
                },
            }
    except ssl.SSLCertVerificationError as exc:
        raise TlsProbeFailure(
            f"certificate verification failed: {exc.verify_message or exc}",
            kind="certificate_validation",
        ) from exc
    except ssl.SSLError as exc:
        message = sanitize_text(exc, 256)
        lower = message.lower().replace("_", " ")
        kind = "protocol_refused" if "alert protocol version" in lower else "inconclusive"
        raise TlsProbeFailure(f"handshake failed: {message}", kind=kind) from exc
    except (socket.timeout, OSError) as exc:
        raise TlsProbeFailure(f"handshake failed: {sanitize_text(exc, 256)}",
                              kind="inconclusive") from exc
    finally:
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass


class TlsAnalysisTool:
    name = "tls-analysis"
    capability = "tls-security-analysis"
    contact_tier = 2

    def __init__(self, settings: Settings, probe=None):
        self.settings = settings
        self.probe = probe or default_probe

    def run(self, target: ValidatedTarget, resolved: list[str]) -> dict:
        s = self.settings
        budget = int(s.tls_handshake_budget)
        used = 0
        ip = resolved[0]
        timeout = float(s.http_timeout_seconds)
        errors: list[str] = []
        last_probe_failure: str | None = None

        def do_probe(min_v=None, max_v=None, verify=False):
            nonlocal used, last_probe_failure
            last_probe_failure = None
            if used >= budget:
                last_probe_failure = "budget"
                return None
            used += 1
            try:
                return self.probe(ip, target.hostname, target.port, min_v, max_v, verify, timeout)
            except ToolError as exc:
                errors.append(sanitize_text(exc, 256))
                last_probe_failure = getattr(exc, "kind", "inconclusive")
                return None

        main = do_probe()  # unverified: extract presented cert
        if main is None:
            raise ToolError(f"default handshake failed: {errors[0] if errors else 'unknown'}")
        cert = main.get("cert", {}) or {}
        # Sanitise cert fields even from injected probes (untrusted data).
        cert = {
            **cert,
            "subject": sanitize_text(cert.get("subject", ""), 256),
            "issuer": sanitize_text(cert.get("issuer", ""), 256),
            "san": [[sanitize_text(k, 32), sanitize_text(v, 256)]
                    for k, v in (cert.get("san") or []) if isinstance(k, str)],
            "not_before": sanitize_text(cert.get("not_before", ""), 64),
            "not_after": sanitize_text(cert.get("not_after", ""), 64),
        }

        validation_error: str | None = None
        validation_mode = "system-roots"
        # V-12: skip verification only for genuinely private/loopback lab
        # pinned IPs; a global lab flag must not disable validation for
        # public targets.
        lab_ip = False
        try:
            _addr = ipaddress.ip_address(ip)
            if _addr.version == 6 and _addr.ipv4_mapped is not None:
                _addr = _addr.ipv4_mapped
            lab_ip = bool(_addr.is_private or _addr.is_loopback)
        except ValueError:
            lab_ip = False
        if s.allow_private_lab_targets and lab_ip:
            validation_mode = "not-checked (lab opt-in: private target, verification skipped)"
        elif used >= budget:
            # V-11: budget exhausted before the verification probe — this is
            # "not checked", never a validation *failure* finding.
            validation_mode = "not-checked (handshake budget exhausted before verification probe)"
        else:
            verified = do_probe(verify=True)
            if verified is None:
                if last_probe_failure == "certificate_validation":
                    validation_error = errors[-1].replace("certificate verification failed: ", "")
                    if "hostname" in validation_error.lower() or "mismatch" in validation_error.lower():
                        validation_error = f"hostname mismatch: {validation_error}"
                    elif "expired" in validation_error.lower():
                        validation_error = f"expired: {validation_error}"
                else:
                    validation_mode = "not-checked (system-roots verification handshake inconclusive)"

        san_match = _name_in_san(target.hostname, [tuple(x) for x in cert.get("san", [])])
        if not san_match and validation_mode == "system-roots" and not validation_error:
            validation_error = "hostname mismatch: exact hostname not covered by SANs"

        floor: dict[str, bool | None] = {}
        for version in ("TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"):
            result = do_probe(min_v=version, max_v=version)
            if result is not None:
                floor[version] = True
            elif last_probe_failure == "protocol_refused":
                floor[version] = False
            else:
                floor[version] = None

        not_after = _parse_cert_time(str(cert.get("not_after", "")))
        days = (not_after - datetime.now(timezone.utc)).days if not_after else None

        checks, findings = tls_catalogue(cert, validation_error, main, floor, days)
        if not cert.get("key", {}).get("type"):
            checks.append({"check": "cert_key_size", "status": "not_checked",
                           "observed": "", "expected": "key type/size (DER parse unavailable)",
                           "severity": "", "remediation": ""})
        if validation_mode.startswith("not-checked"):
            checks.append({"check": "cert_validation", "status": "not_checked",
                           "observed": validation_mode, "expected": "system-roots validation",
                           "severity": "", "remediation": ""})
            findings = [f for f in findings if f.check != "cert_validation"]
        if not san_match:
            checks.append({"check": "cert_san_coverage", "status": "mismatch" if validation_mode == "system-roots" else "observed",
                           "observed": str(cert.get("san", []))[:256],
                           "expected": f"SAN covering {target.hostname}", "severity": "", "remediation": ""})

        result = {
            "handshakes_used": used, "handshake_budget": budget,
            "pinned_ip": ip, "negotiated": {"version": main.get("version"),
                                            "cipher": main.get("cipher"), "alpn": main.get("alpn")},
            "cert": cert, "cert_der_sha256": main.get("cert_der_sha256", ""),
            "san_covers_hostname": san_match,
            "validation_mode": validation_mode, "validation_error": validation_error,
            "version_floor": {"TLS 1.3": floor.get("TLSv1.3"), "TLS 1.2": floor.get("TLSv1.2"),
                              "TLS 1.1": floor.get("TLSv1.1"), "TLS 1.0": floor.get("TLSv1")},
            "probe_errors": errors, "checks": checks,
            "client": {"python_ssl": ssl.OPENSSL_VERSION,
                       "note": "TLS results are relative to this client configuration"},
            "not_checked": ["OCSP stapling (not exposed reliably by stdlib ssl)",
                            "SSLv3 (client cannot offer it; ordinary-negotiation refusal only)",
                            "exploit-class probes (ROBOT/Heartbleed/CCS oracles) — out of scope",
                            "other ports/hosts, hosted grading (SSL Labs)"],
        }
        return {"result": result, "findings": findings,
                "arguments": [target.https_url()], "resolved": [ip]}
