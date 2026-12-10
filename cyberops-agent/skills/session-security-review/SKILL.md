---
name: session-security-review
description: Review observed Set-Cookie attributes and public session-interface clues. Use when HTTP responses set cookies or expose login/session routes.
metadata:
  author: CyberOps
  version: "1.0"
---

# Session and cookie review

Analyze cookie names and attributes only; never retain or repeat cookie values.
Check Secure, HttpOnly, SameSite, Path, Domain, and prefix constraints. Treat
the name-based distinction between session and non-session cookies as a
heuristic, and state when session purpose cannot be confirmed. A cookie flag
observation alone does not prove session compromise.

Do not log in, replay cookies, enumerate accounts, or test session fixation.
Use the pinned OWASP WSTG and Cheat Sheet Series references in
`sources.lock.json` for review questions.
