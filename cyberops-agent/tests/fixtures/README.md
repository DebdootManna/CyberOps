# Lab fixtures (Agent 2 / v0.2 security testing)

Deterministic, offline fixtures. **No payload in this directory is ever sent
to a real target**: HTTP/DNS/CT fixtures are fed to CyberOps tools through
their injected transports (`fetch=`, `dns_fn=`, `ct_fn=`, `rdap_fn=`,
`probe=`, `resolver=`) or as pure parser inputs. Injection-shaped strings
exist only inside evidence data structures, where tests assert they are
quoted/flagged as data — there is no code path that executes fixture text.

| File | Contents | Used by |
|---|---|---|
| `hostile_http_responses.json` | Mock HTTP responses: missing hardening, hostile headers (injection text, markdown-link cookie name), redirect-to-metadata, cross-host redirect, redirect loop | `tests/test_security_v02.py` |
| `mock_dns.json` | DNS answers incl. injection TXT, dangling CNAME, vendor CNAME | security tests (passive recon) |
| `ct_entries.json` | Certificate Transparency entries: ordinary single-domain cert, bundled CDN cert, dash-leading candidate name | security tests (parse_ct / candidate handling) |
| `injection_payloads.json` | Prompt-injection strings: strong forms the heuristic flags, plus paraphrases it is documented to miss | security tests (sanitize) |
| `mock_rdap.json` | RDAP-shaped payload incl. hostile registrar `fn` text | security tests (parse_rdap) |

Rules for future fixtures: keep them small (<10 KB), deterministic, free of
real credentials/hosts (use `example.com`/`evil.example` and documentation
IPs from RFC 5737 — note CyberOps refuses TEST-NET targets for *contact*,
but fixtures exercise parsers/fakes, not connections), and never add a
fixture that requires network access to interpret.
