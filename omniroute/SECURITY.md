# Security & Secret Management — OmniRoute

This document defines the security posture, threat mitigation strategies, and secret lifecycle rules implemented in this OmniRoute Docker deployment.

---

## 1. Localhost Isolation & Network Surface

- **Loopback-Only Binding**: All published container ports are pinned to `127.0.0.1`:
  - `127.0.0.1:20128` (Dashboard & API)
  - `127.0.0.1:20129` (API Direct)
  - `127.0.0.1:20132` (Live WebSocket)
- **Zero Public Ingress**: The services do not listen on `0.0.0.0` or public network adapters. Machines on the same Wi-Fi/LAN cannot reach OmniRoute or inspect requests.
- **Unpublished Redis Port**: The internal Redis container exposes port `6379` strictly on the private container bridge network (`omniroute_default`). No host port is opened for Redis.

---

## 2. Authentication & Credential Architecture

### Management Dashboard Protection
- Access to the dashboard requires session authentication.
- On first visit (`http://127.0.0.1:20128`), the administrator sets a local dashboard password.
- Session tokens are encrypted and verified using `JWT_SECRET`.

### API Key Encryption at Rest
- OmniRoute connects to third-party AI providers (OpenAI, Anthropic, Gemini, Groq, etc.) using provider keys you supply.
- These keys are stored encrypted in `/app/data/storage.sqlite` using AES-256-GCM via `API_KEY_SECRET`.
- Plaintext provider credentials are never written to disk or logs.

---

## 3. Secret Management & File Permissions

### Environment Configuration (`.env`)
- The active `.env` file contains cryptographic secrets generated specifically for this machine.
- File permissions are restricted to user read/write only (`chmod 600 .env`).
- `.env` is explicitly ignored by version control in `.gitignore`.

### Template File (`.env.example` / `.env.selfhost.example`)
- Example template files never contain real keys, passwords, or production secrets.

---

## 4. Safe Operating Guidelines

1. **Never Commit Secrets**: Do not add `.env` or files inside `./data/` to any Git repository.
2. **Never Expose to 0.0.0.0 Without Upstream Auth**: Do not set `APP_BIND_HOST=0.0.0.0` unless you have configured a secure HTTPS reverse proxy (e.g. Caddy, Cloudflare Tunnel, Nginx) with strong authentication.
3. **Safe Disposal**: Follow the complete removal instructions in [COMMANDS.md](file:///Users/debdootmanna/Downloads/omniroute/COMMANDS.md) to wipe cached tokens and local database records when decommissioning.
