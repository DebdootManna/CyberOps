# Cybersecurity Tools — Evaluation for CyberOps

> **Scope:** Tool *research only*. Nothing was installed and no tool was run
> against any target. Local checks were limited to `which …` / `--version`
> on this machine.
> **Researched:** 2026-12-09 · **Labels:** [Verified] fetched/checked ·
> [Assumption] not measured · [Recommendation] judgement.

## 1. Local baseline (verified 2026-12-09)

This machine: Apple M2 (arm64), **8.0 GB RAM** (`sysctl hw.memsize`),
macOS 27.2.1, Python 3.15.2, Docker 29.10.1, OpenCode v2.4.3, `jq`, `git`,
clang 21 present; **Go is not installed**.

| Tool | Local presence [Verified] | Note |
|---|---|---|
| `dig` 9.10.6 | `/usr/bin/dig` | DNS queries (A/AAAA/CNAME/MX/TXT/NS/SOA/CAA) |
| `curl` 8.7.1 | `/usr/bin/curl` (LibreSSL 3.3.6) | Header capture today; transport differences vs Docker curl must be recorded as evidence metadata |
| `openssl` 4.1.0 | `/opt/homebrew/bin/openssl` — **and** a different `/usr/bin/openssl` also exists | **[Risk]** Two versions on PATH: CyberOps must pin/record the exact binary+version used, or run in Docker where only one exists |
| `whois` | `/usr/bin/whois` | Legacy WHOIS client; RDAP preferred where available |
| `host`/`nslookup` | present | Redundant with `dig` |
| Python 3.15 | present | stdlib `ssl`/`http.client`/`socket`/`hashlib` — zero-install TLS/HTTP checks |
| Docker 29.10.1 | present | arm64 images run natively on M2; this is the reproducibility path |

**[Recommendation]** Phase 1 needs **zero new installs**: `dig` + `whois`/RDAP
+ crt.sh (HTTPS API, no install) + `curl`/Python stdlib + `openssl` cover all
three initial capabilities. Every optional binary below is phase 2+, added
only after a pinned, checksummed, arm64-verified build path exists.

## 2. Tool-by-tool evaluation

Metadata from the GitHub API on 2026-12-09 (stars/push/licence). The API
rate limit was reached during this research; entries fetched after that
(httpx) are flagged. Resource figures are **[Assumption]** estimates — no
tool was installed or measured, per instructions.

### 2.1 Passive reconnaissance

| Tool | Purpose | Licence | OS / Docker | Footprint [Assumption] | Verdict |
|---|---|---|---|---|---|
| **crt.sh** (service, not software) | Certificate Transparency search: `https://crt.sh/?q=%25.example.com&output=json` | Free public service (Sectigo) | HTTPS API; no install | None locally; query volume is rate-limited by the shared service | **Phase 1 source.** Cache results; bounded queries. Terms: heavy automated use gets throttled — do not hammer. Its read-only Postgres “guest” access (suggested by UseOSINT) is **not** recommended for CyberOps: unbounded SQL against shared infra |
| **`dig`** (+ public resolver) | DNS record sets, CNAME chains, resolver classification | System BIND tools (present) | macOS native; `bind-tools` in Linux/Docker | ~0 | **Phase 1.** Resolution via a public recursive resolver is the grey zone: no traffic to the target's *servers*, but queries are visible to the resolver/authoritative operators. CyberOps skill must label tiers honestly (§5 of SECURITYCAPABILITIES) |
| **`whois` / RDAP endpoints** | Registration, registrar, dates, status, abuse contacts | System client; RDAP over HTTPS | Native | ~0 | **Phase 1.** Prefer RDAP (structured JSON); WHOIS is rate-limited and increasingly redacted. Registrant personal data = GDPR-relevant: minimise, don't republish |
| **subfinder** (`projectdiscovery/subfinder`) | Passive subdomain enumeration aggregating many sources | MIT [Verified] · 14,947 stars · Go | macOS/Linux/Docker arm64 **[Assumption: verify release assets]**; **Go not installed here** → binary or Docker only | Small Go binary (tens of MB class) | **Phase 2 candidate.** Keyless coverage is reduced **[Assumption — some sources need API keys]**; keys policy must be decided first. Never with active/brute-force sources in phase 1 |
| **dnsx** (`projectdiscovery/dnsx`) | Bulk DNS resolution/classification of candidate names | MIT [Verified] · 2,939 stars | As subfinder | Small | **Phase 2 candidate** for resolving CT candidates at scale instead of shelling `dig` per name. Must detect wildcard DNS (see SECURITYCAPABILITIES) |
| **Amass** (`OWASP/Amass`) | Attack-surface mapping; passive *and* active modes | Licence detection **NOASSERTION** [Verified] — resolve SPDX before any use · 15,616 stars · repo ~398 MB | Go/Docker | Heaviest of the recon set; config/DB state | **Defer.** One-flag-away-from-active is exactly the failure mode phase 1 must avoid; revisit for phase 2 with locked passive config |

### 2.2 HTTP security analysis

| Tool | Purpose | Licence | Footprint | Verdict |
|---|---|---|---|---|
| **`curl`** | Single-request header/cookie/TLS metadata capture (`-sI`, `-D - -o /dev/null`, redirect tracing) | NOASSERTION via API (curl's licence is permissive custom MIT-style — **[Assumption]** confirm bundled `COPYING` before redistributing in an image) · present locally | ~0 | **Phase 1**, via Agent-1-owned wrapper only (argument-array exec, timeouts, size caps, fixed UA, redirect limit). Never free-form model-typed curl |
| **Python stdlib (`http.client`+`ssl`)** | Same checks with structured output, cert details in one pass | PSF (runtime present) | ~0 | **Phase 1 preferred inside wrappers** — parseable JSON evidence, no shell quoting pitfalls, SNI/ALPN control. Disadvantage: stdlib HTTP/2 absence **[Assumption: curl/nghttp2 vs stdlib http1.1 only]** — record negotiated protocol honestly |
| **WhatWeb / WAFW00F / Nikto** | Technology/WAF fingerprinting; Nikto = active web-server scan | Nikto: NOASSERTION via API [Verified]; prominent Perl scanner | Small–moderate | **Defer/exclude phase 1.** Fingerprinting-by-requests blurs passive; Nikto is multi-request active scanning — phase 3 at earliest, authorised-lab only |
| **securityheaders.com / Mozilla Observatory-style APIs** | Hosted header grading | Third-party services with their own terms/quotas | None locally | **Exclude phase 1.** Sends the target hostname to a third party, opaque grading, extra dependency. CyberOps' own header catalogue is ~100 lines of checks — own it |
| **OWASP ZAP** (`zaproxy/zaproxy`) | Full web-app proxy/scanner (passive + active modes) | Apache-2.0 [Verified] · 16,409 stars · Java, repo ~203 MB | **Large: JVM, hundreds of MB–GB RAM class [Assumption]** — hostile on an 8 GB machine running OpenCode + gateway + Docker | **Phase 3, lab targets only.** Right tool eventually; wrong size/risk for initial release |

### 2.3 TLS analysis

| Tool | Purpose | Licence | Footprint | Verdict |
|---|---|---|---|---|
| **`openssl s_client`** | Handshake inspection: negotiated version/cipher, full chain, SANs, expiry, issuer, key/sig alg | Present (dual local versions — §1) | ~0 | **Phase 1.** Enumerating *all* versions/ciphers takes multiple handshakes: CyberOps must budget them (e.g. ≤20) and say so. Does not exploit anything |
| **Python stdlib `ssl`** | Same, structured (`getpeercert`, `version()`, `cipher()`, verified-chain result) | Present | ~0 | **Phase 1 preferred in wrappers.** Version/cipher *offer* probing still needs repeated handshakes with differing `minimum/maximum_version` |
| **SSL Labs API** | Hosted deep TLS grading | Third-party API, rate-limited, hostname shared with Qualys | None locally | **Exclude phase 1** (same reasons as header APIs; plus slow async assessments). Optional later with explicit “this sends your hostname to Qualys” warning |
| **testssl.sh** (`drwetter/testssl.sh`) | Exhaustive TLS scanner (versions, ciphers, vulns such as ROBOT/Heartbleed checks, cert analysis) | GPL-2.0 [Verified via API; star count returned as 1 — **[Unverified] anomaly, re-check repo identity before any use**] | Bash+openssl; runs minutes per host **[Assumption]**; a few MB script | **Phase 2 candidate, with eyes open:** GPL-2.0 obligations if modified/redistributed; script is effectively “code you run” — audit before Dockerising; large handshake budget must be an explicit authorised-mode choice, not phase-1 default |
| **sslscan** (`rbsec/sslscan`) | Cipher/protocol enumeration | GPL-3.0 [Verified] · 2,645 stars · C | Small binary; compile or package | **Phase 2 alternative to testssl.sh.** GPL-3.0; arm64 package availability **[Assumption — verify]** |
| **sslyze** (`nabla-c0d3/sslyze`) | Python TLS scanner library/CLI | **AGPL-3.0** [Verified] · 3,805 stars | Python deps, heavier | **Deprioritise.** AGPL network-copyleft + dependency weight; `openssl`+stdlib covers phase 1–2 needs without it. Legal review required before any AGPL tool is bundled into a service |

### 2.4 Vulnerability assessment (phase 2+ — researched, not initial)

| Tool | Purpose | Licence | Verdict |
|---|---|---|---|
| **Syft** (`anchore/syft`) + **Grype** (`anchore/grype`) | SBOM generation; dependency/container vuln matching vs CVE feeds | Apache-2.0 both [Verified] · 10,040 / 13,435 stars · Go | **Phase 2 top candidate** for the dependency-vulnerability capability: single static Go binaries class **[Assumption on size]**, arm64 Docker **[Assumption — verify]**, no target contact (operates on local artefacts). CVE DB freshness/feed source must be recorded in evidence |
| **Nuclei** (`projectdiscovery/nuclei`) | Template-driven active vuln scanning | MIT [Verified] · 33,654 stars | **Exclude until an explicit active-testing capability is authorised.** Template corpus provenance/age drives false positives; request volume is the opposite of phase 1. If adopted later: pinned template set, rate limits, lab-first |
| **Gitleaks** (`gitleaks/gitleaks`) | Secret scanning in repos/files | MIT [Verified] · 31,681 stars | **Phase 2 candidate** for forensics/repo triage (local files only). Ruleset provenance matters; findings are leads, verify without using leaked credentials |
| **TruffleHog** (`trufflesecurity/trufflehog`) | Secret scanning + live verification | **AGPL-3.0** [Verified] | Deprioritise behind Gitleaks for the same AGPL reason as sslyze; live-verification features also risk using found credentials — out of scope |

### 2.5 Digital forensics (phase 2+ — researched, not initial)

Local-file triage needs no network and no authorisation against third
parties, which makes it an attractive phase 2 — but evidence handling
( hashing before opening, read-only mounts, chain-of-custody notes) is its
own design problem:

| Tool | Purpose | Licence | Verdict |
|---|---|---|---|
| `shasum`/`sha256sum`, `file`, `stat`, `strings` | Hashing, type/magic, metadata | System tools (present-class on macOS) | **Phase 1.5:** available today; a file-triage skill is mostly procedure + reporting, little new tooling |
| **ExifTool** | Rich metadata incl. embedded docs/streams | Artistic/GPL dual **[Assumption — confirm before bundling]** | Phase 2 candidate; parser attack surface argues for Docker-sandboxed use on untrusted files |
| **YARA** (`VirusTotal/yara`) | Rule-based pattern matching over files | BSD-3-Clause [Verified] · 10,102 stars | Phase 2 candidate behind Trail of Bits `yara-rule-authoring` *concepts* (rewritten). Rule provenance is the trust question |
| Anything executing/opening suspicious files on the host | — | — | **Never.** Static-only, sandboxed, hashed-first. Full boundaries in SECURITYCAPABILITIES |

## 3. Cross-cutting tool criteria bagged for Agent 1

1. **Own the wrapper.** Skills must call Agent-1-owned wrappers with
   argument arrays (no shell string interpolation), validated hostnames,
   timeouts, output-size caps, and structured JSON evidence. A skill that
   tells the model to “run curl …” free-form is a prompt-injection amplifier.
2. **Pin everything.** Binary version + checksum or Docker digest; record
   tool/version in every evidence record. The dual-`openssl` situation on
   this machine is the cautionary tale.
3. **arm64 or it doesn't ship.** Verify darwin-arm64 / linux-arm64 artefacts
   before promising any Go tool; local Go toolchain is absent, so Docker
   images are the default delivery vehicle.
4. **Licence before bundling.** MIT/Apache-2.0/BSD: straightforward.
   GPL-2.0/3.0 (testssl.sh, sslscan): obligations on redistribution/
   modification. AGPL-3.0 (sslyze, TruffleHog): treat as blocked pending
   project-owner decision. NOASSERTION (Amass, Nikto, curl via API):
   resolve the actual licence text before shipping.
5. **8 GB budget.** OpenCode + (future) OmniRoute + Docker share 8 GB.
   Phase-1 tools are all ~0 marginal cost. ZAP-class JVM tools and
   testssl.sh long scans do not belong in the default path.
6. **No third-party grading APIs in phase 1** (SSL Labs, securityheaders,
   Observatory, Shodan/Censys/VirusTotal, ipinfo): each leaks the target
   (and sometimes evidence) to an outside party and adds quota/ToS risk.
   Any future use needs an explicit user-facing disclosure of *what host/
   data leaves the machine*.
7. **Version skew is evidence.** curl/LibreSSL vs curl/OpenSSL, dig versions,
   resolver choice — log them. TLS results especially are
   client-configuration-sensitive.

## 4. Recommended tool set by capability

| Capability | Phase 1 (build now) | Phase 2 candidates | Excluded/deferred |
|---|---|---|---|
| Passive web reconnaissance | `dig`, RDAP/`whois`, crt.sh API, Python stdlib (parsing/dedupe) | subfinder, dnsx (pinned Docker, keyless config) | Amass active modes, brute-force wordlists, httpx probing, keyed intel APIs |
| HTTP security analysis | Python stdlib `http.client`+`ssl` **or** wrapper-driven `curl` (Agent 1 picks one; record which) | WhatWeb-class fingerprinting (bounded) | Nikto, ZAP active, hosted header graders |
| TLS security analysis | `openssl s_client` / Python stdlib `ssl` with handshake budget | testssl.sh **or** sslscan (licence-reviewed, Docker) | sslyze (AGPL), SSL Labs API (phase 1) |
| Reporting / CVSS advisory | None (pure procedure; FIRST CVSS v4.0 spec as reference) | CVE feed lookup (NVD/OSV) behind own wrapper | — |
| Dependencies/SBOM (future) | — | Syft + Grype | — |
| File triage (future) | `shasum`, `file`, `stat` procedure | ExifTool (sandboxed), YARA, Gitleaks | Executing samples, AV-cloud uploads without disclosure |

## 5. Outstanding verifications (before Agent 1 builds on this)

- [ ] Re-confirm `drwetter/testssl.sh` canonical repo, licence file, and
      maintenance (API star anomaly — §2.3).
- [ ] Confirm arm64 release assets / Docker images for subfinder, dnsx,
      syft, grype, gitleaks.
- [ ] Resolve NOASSERTION licences (Amass, Nikto, curl) from licence texts.
- [ ] Decide keyed-source policy (subfinder sources, intel APIs) — CyberOps
      phase 1 recommendation: **none**.
- [ ] Decide CyberOps' own licence — gates GPL/AGPL/CC-BY-SA reuse questions
      across all docs in this folder.
- [ ] Measure (in Docker, on a local test server — never an external target)
      actual runtimes for any phase-2 tool before committing to it.

## Sources

GitHub API repo metadata and raw licence/README fetches, 2026-12-09:
subfinder, dnsx, Amass, sslscan, testssl.sh, sslyze, nuclei, Nikto, ZAP,
syft, grype, gitleaks, TruffleHog, YARA, curl. Local `which`/`--version`
checks as tabled in §1. Star counts are snapshots and will drift.
