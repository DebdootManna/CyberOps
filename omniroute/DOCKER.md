# Docker Architecture & Deployment Reference — OmniRoute

This document provides a technical breakdown of the Docker deployment architecture used for OmniRoute on macOS (Apple Silicon).

---

## 1. Official Deployment Strategy: Why `docker-compose.selfhost.yml`?

The official OmniRoute repository provides several Docker Compose configurations:

1. **`docker-compose.yml` (Advanced Profile-Based)**:
   Designed for complex clusters with optional sidecars (`qdrant`, `bifrost`, `cliproxyapi`, `runner-web` with Chromium). Running a bare `docker compose up -d` in this file only starts Redis because all other services are gated behind Compose profiles (`--profile base`, `--profile web`, `--profile cli`).

2. **`docker-compose.prod.yml` (Production Snapshot)**:
   Targeted for running isolated local production snapshots during core development, relying on local image builds.

3. **`docker-compose.selfhost.yml` (Official Zero-Fee Self-Host)**:
   **Chosen Configuration**: This is the official single-user self-host carrier introduced in v3.8.51+. It satisfies all operational constraints:
   - Zero local build overhead (pulls multi-arch ARM64 images directly from Docker Hub).
   - Minimal resource footprint (~430 MB RAM combined), ideal for an 8 GB RAM MacBook Air M2.
   - Enforces localhost loopback binding (`127.0.0.1`) out of the box.
   - Includes official container health checks and dependencies.
   - Binds persistent data directly to `./data` for transparent backups.

---

## 2. Container Components & Roles

### A. OmniRoute Service (`omniroute`)
- **Container Name**: `omniroute`
- **Image**: `diegosouzapw/omniroute:latest` (Official multi-arch image, native `linux/arm64`)
- **Base OS**: Debian 13 (Trixie Slim) + Node.js 26 runtime
- **Role**:
  - Serves Next.js 16 management dashboard and web UI.
  - Implements the `/v1/chat/completions`, `/v1/models`, and proxy endpoints.
  - Manages provider connection credentials, routing fallbacks, and token compression.
  - Connects to SQLite for data persistence and Redis for rate-limiting.
- **Health Check**:
  - Command: `node healthcheck.mjs`
  - Interval: 30s | Timeout: 5s | Retries: 3 | Start Period: 20s

### B. Redis Service (`omniroute-redis`)
- **Container Name**: `omniroute-redis`
- **Image**: `docker.io/library/redis:8.6.5-alpine` (Official Alpine image, native `linux/arm64`)
- **Role**:
  - High-performance, in-memory store for distributed rate limiting, quota tracking, and request locks.
  - Not exposed to the host system or network; internal communication only.
- **Command**: `redis-server --save 60 1 --loglevel warning`
- **Health Check**:
  - Command: `redis-cli ping`
  - Interval: 10s | Timeout: 5s | Retries: 3

---

## 3. Storage & Volume Mappings

| Storage Type | Host Path / Volume Name | Container Mount | Purpose |
|---|---|---|---|
| **Bind Mount** | `./data` (in project directory) | `/app/data` | Stores SQLite database (`storage.sqlite`), runtime logs, and encrypted secrets (`server.env`) |
| **Named Volume** | `redis-data` | `/data` | Stores Redis RDB snapshot dumps (`dump.rdb`) |

> **Data Persistence Guarantee**: When containers are stopped or recreated (`docker compose down && docker compose up -d`), all database records, provider API keys, and configurations stored in `./data` remain completely intact.

---

## 4. Network Configuration

- **Network Name**: `omniroute_default` (Bridge network driver)
- **Host Port Bindings**:
  - `127.0.0.1:20128` -> Container `20128` (Dashboard & Web UI)
  - `127.0.0.1:20129` -> Container `20129` (Dedicated API Proxy)
  - `127.0.0.1:20132` -> Container `20132` (Real-time Live WebSocket)
- **Internal DNS**:
  - The `omniroute` container resolves Redis via its Compose service name `redis` at `redis://redis:6379`.
  - Redis publishes no host ports, eliminating host-side port conflicts.

---

## 5. Startup Sequence & Dependencies

```mermaid
sequenceDiagram
    autonumber
    actor User as User / Docker Compose
    participant Redis as omniroute-redis
    participant App as omniroute
    participant Storage as ./data (SQLite)

    User->>Redis: Launch container
    Redis->>Redis: Run health check (redis-cli ping)
    Note over Redis: Status: healthy
    Redis-->>App: depends_on condition satisfied
    User->>App: Launch omniroute container
    App->>Storage: Mount ./data & run SQLite schema migrations
    App->>Redis: Connect to redis://redis:6379
    App->>App: Start Next.js server & run healthcheck.mjs
    Note over App: Status: healthy
    App-->>User: Ready on http://127.0.0.1:20128
```
