# Passive Recon Confidence & Posture (implemented in tools/passive_recon.py)

Inventory and attribution are graded separately, per candidate host:

- **Inventory Confirmed** — name is at/under the target apex in CT logs.
  **Unconfirmed** — sibling/other registrable domain (reported, never adopted as subject).
- **Attribution Confirmed** — resolves and is under the apex.
  **Probable** — resolves but outside the apex.
  **Unconfirmed** — shared/bundled CDN certificate (many unrelated names on one
  cert), CNAME-only to a vendor, does-not-resolve, or wildcard DNS makes bulk
  resolution meaningless.

Posture observations (as published, Informational): SPF (`v=spf1` TXT),
DMARC (`_dmarc.<domain>` TXT), CAA. DKIM is "not checked" unless a selector is
evidenced — selectors are never guessed. A CNAME to a non-resolving vendor
target is a **lead** ("verify takeover risk"), never a conclusion.

CT is not an inventory: it misses wildcard-cert-only hosts after the switch,
private-CA/self-signed/origin-cert hosts, and HTTP-only hosts. Every report
must state this.
