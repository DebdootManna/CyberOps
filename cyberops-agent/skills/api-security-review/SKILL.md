---
name: api-security-review
description: Review publicly documented API routes and schemas without sending state-changing requests. Use when OpenAPI, Swagger, or API routes are discovered.
metadata:
  author: CyberOps
  version: "1.0"
---

# Public API surface review

Inspect only fetched public API documentation and safe GET observations.
Summarize route and method exposure, authentication hints, versioning, and
data types. A documented route is not proof of an access-control defect.
Never call an operation merely because the specification lists it. Do not
send POST, PUT, PATCH, DELETE, credentials, or guessed object identifiers.

Separate confirmed facts in the specification from questions requiring
authorized application-owner review. Use the pinned OWASP WSTG and Cheat
Sheet Series references listed in `sources.lock.json`.
