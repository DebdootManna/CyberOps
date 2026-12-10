# Step-by-Step Setup Guide — OmniRoute on macOS (Apple Silicon)

This guide documents the exact, reproducible process to set up OmniRoute from scratch on macOS (ARM64 / Apple Silicon) using Docker Desktop.

---

## 1. System Requirements & Verification

### Hardware & OS
- **Machine**: Mac with Apple Silicon (M1/M2/M3/M4)
- **RAM**: 8 GB RAM (or higher)
- **Disk Space**: ≥ 3 GB available storage
- **OS**: macOS Sonoma or later

### Software Prerequisites
- **Docker Desktop**: Ensure Docker Desktop is installed and running.
  Check status in your terminal:
  ```bash
  docker --version
  docker compose version
  ```
  *Expected Output:*
  - Docker Engine 24.x+ (e.g., Docker 29.x)
  - Docker Compose v2.x+ (e.g., Compose v5.x or v2.x)

---

## 2. Directory & Workspace Initialization

All files and persistent data must remain strictly inside the project root `/Downloads/omniroute`:

```bash
cd ~/Downloads/omniroute
pwd
```

Ensure the runtime data directory is created:
```bash
mkdir -p data
```

---

## 3. Retrieve Official Deployment Files

Download the official `docker-compose.selfhost.yml` and `.env.selfhost.example` from the official repository:

```bash
curl -fsSL https://raw.githubusercontent.com/cheaper-inference/OmniRoute/main/docker-compose.selfhost.yml -o docker-compose.selfhost.yml
curl -fsSL https://raw.githubusercontent.com/cheaper-inference/OmniRoute/main/.env.selfhost.example -o .env.selfhost.example
```

---

## 4. Environment Configuration (.env)

1. Create your active `.env` file:
   ```bash
   cp .env.selfhost.example .env
   ```

2. Generate strong, unique cryptographic secrets:
   Generate `JWT_SECRET` (base64, 48 bytes) and `API_KEY_SECRET` (hex, 32 bytes):
   ```bash
   python3 -c "import secrets; print('JWT_SECRET=' + secrets.token_urlsafe(48)); print('API_KEY_SECRET=' + secrets.token_hex(32))"
   ```

3. Populate `.env`:
   Ensure your `.env` contains:
   ```env
   # Ports
   DASHBOARD_PORT=20128
   API_PORT=20129
   LIVE_WS_PORT=20132

   # Loopback only
   APP_BIND_HOST=127.0.0.1

   # Authentication
   REQUIRE_API_KEY=false
   JWT_SECRET=<your_generated_jwt_secret>
   API_KEY_SECRET=<your_generated_api_key_secret>

   # Memory limit for V8
   OMNIROUTE_MEMORY_MB=2048
   ```

4. Lock down file permissions:
   ```bash
   chmod 600 .env
   ```

---

## 5. Deployment with Docker Compose

1. **Pull the official prebuilt ARM64 Docker images**:
   ```bash
   docker compose -f docker-compose.selfhost.yml pull
   ```

2. **Launch the services in detached mode**:
   ```bash
   docker compose -f docker-compose.selfhost.yml up -d
   ```

3. **Verify running containers and health checks**:
   ```bash
   docker compose -f docker-compose.selfhost.yml ps
   ```

Both `omniroute` and `omniroute-redis` should transition to `healthy`.

---

## 6. Verification and Health Testing

1. **Test the HTTP Health Endpoint**:
   ```bash
   curl -s http://127.0.0.1:20128/api/health
   ```
   *Expected Response:*
   ```json
   {"status":"ok","timestamp":"2026-11-17T15:56:24.726Z"}
   ```

2. **Test Dashboard UI HTTP Headers**:
   ```bash
   curl -I http://127.0.0.1:20128
   ```
   *Expected Response:*
   `HTTP/1.1 307 Temporary Redirect` -> `location: /dashboard`

3. **Test API Authentication Guard**:
   ```bash
   curl -i http://127.0.0.1:20128/v1/models
   ```
   *Expected Response:*
   `HTTP/1.1 401 Unauthorized` (`invalid_api_key`) — confirming the security layer is active.

---

## 7. First-Time Dashboard Onboarding

1. Open your web browser on macOS:
   ```
   http://127.0.0.1:20128
   ```
2. The initial onboarding setup wizard will guide you to:
   - Create your local administrator dashboard password.
   - Configure your first AI provider (e.g. OpenAI, Anthropic, Gemini, Groq, Ollama, etc.).
   - Generate your local client API key for tools like Cursor, Claude Code, or Codex.
