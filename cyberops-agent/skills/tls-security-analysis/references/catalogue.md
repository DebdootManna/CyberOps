# TLS Catalogue (severity defaults — implemented in tools/catalogues.py)

Basis: configuration/policy guidance. Client-relative: every result is
"accepted/presented to our client config", with Python/OpenSSL version in evidence.

| Check | Condition → severity |
|---|---|
| Certificate validation vs system roots | expired or hostname mismatch → High; untrusted/self-signed/other defect → Medium |
| Expiry window | <14 days → Medium; <90 days → Low |
| RSA key | <2048 bits → Medium · EC <224 bits (if parsed) → Medium per key check |
| Signature algorithm | MD5 → High; SHA-1 → Medium |
| Negotiated cipher | RC4/3DES/DES/EXPORT/NULL/MD5 present → Medium |
| Version floor | TLS 1.0 or 1.1 accepted → Low each (policy/compliance, never Critical by default) |

Default probe set: 1 unverified (cert extraction) + 1 verified (system roots)
+ TLS 1.3/1.2/1.1/1.0 floor probes = 6 handshakes, hard cap 20.
OCSP stapling: not checked (stdlib ssl does not expose it reliably).
