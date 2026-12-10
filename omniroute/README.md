# OmniRoute — AI Gateway for Multi-Provider LLMs

OmniRoute is an open-source, high-performance AI Gateway designed to route, aggregate, load-balance, and compress requests across 390+ AI providers (including 150+ free tiers) through a single unified OpenAI-compatible endpoint.

This deployment is configured specifically for **macOS (Apple Silicon / ARM64)** on a MacBook Air M2 using **Docker Desktop** and **Docker Compose**, running completely isolated on localhost (`127.0.0.1`).

---

## Features

- **Multi-Provider Routing**: Single endpoint for OpenAI, Anthropic, Google Gemini, Groq, Mistral, Ollama, DeepSeek, OpenRouter, and more.
- **Token Compression**: Integrated RTK + Caveman stacked prompt compression saving up to 15–95% tokens.
- **Quota & Fallback Management**: Automatic provider failover, load balancing, rate limiting, and free-tier pool management.
- **Self-Host & Zero Cost**: Direct loopback routing with no cloud telemetry, third-party intermediary hops, or subscription fees.
- **Isolated Docker Deployment**: Runs with low memory overhead (~430 MB total RAM), leaving your host macOS system clean.

---

## Project Architecture

```
User / Tools (Claude Code, Cursor, Codex, curl)
                  │
                  ▼
         http://127.0.0.1:20128 (Dashboard / API)
         http://127.0.0.1:20129 (API Direct)
         http://127.0.0.1:20132 (Live WebSocket)
                  │
        ┌─────────┴─────────┐
        │  Docker Network   │
        │  (omniroute_default)
        ▼                   ▼
┌──────────────┐     ┌──────────────┐
│  omniroute   │◄───►│ omniroute-   │
│  (Next.js /  │     │ redis        │
│   Node.js)   │     │ (Redis 8)    │
└───────┬──────┘     └──────┬───────┘
        │                   │
  ./data (Host)      Named Volume
(SQLite DB & Keys)   (redis-data)
```

For comprehensive architectural breakdowns, see [ARCHITECTURE.md](file:///Users/debdootmanna/Downloads/omniroute/ARCHITECTURE.md).

---

## Prerequisites

- **Host Machine**: macOS on Apple Silicon (M1/M2/M3/M4, ARM64)
- **Container Engine**: Docker Desktop for Mac (Docker Engine 24+ & Docker Compose v2+)
- **System Memory**: ~2 GB available memory allocated to Docker Desktop (OmniRoute runs comfortably with 8 GB host RAM)
- **Disk Space**: At least 3 GB free disk space for Docker container images and runtime database

---

## Quick Start

1. **Verify environment and secrets**:
   Ensure `.env` exists with secure keys (already generated in this deployment):
   ```bash
   cp .env.selfhost.example .env
   ```

2. **Start the containers**:
   ```bash
   docker compose -f docker-compose.selfhost.yml up -d
   ```

3. **Open the Web Dashboard**:
   Navigate to [http://127.0.0.1:20128](http://127.0.0.1:20128) in your web browser.

4. **Verify Health**:
   ```bash
   curl -s http://127.0.0.1:20128/api/health
   ```

---

## Endpoints & Port Allocation

All services are bound strictly to `127.0.0.1` (loopback interface):

| Port | Service | Description | Loopback Binding |
|---|---|---|---|
| `20128` | Dashboard & API | Main Web UI, management wizard, and `/v1` proxy | `127.0.0.1:20128` |
| `20129` | API Dedicated | Dedicated OpenAI-compatible `/v1` inference endpoint | `127.0.0.1:20129` |
| `20132` | Live WebSocket | Real-time telemetry, log streaming, and status metrics | `127.0.0.1:20132` |
| `6379` | Redis | Internal rate-limiting backend (container network only) | *Not exposed to host* |

---

## Authentication & Security

- **Dashboard Password**: Set on first visit through the Onboarding Setup Wizard at `http://127.0.0.1:20128`.
- **API Key Security**: Stored API keys are encrypted at rest using AES-GCM via `API_KEY_SECRET`.
- **Session Tokens**: Dashboard sessions are cryptographically signed using `JWT_SECRET`.
- **Localhost Isolation**: Ports are locked to `127.0.0.1`, preventing local network (LAN) and external (WAN) access.

Detailed security documentation is available in [SECURITY.md](file:///Users/debdootmanna/Downloads/omniroute/SECURITY.md).

---

## Documentation Index

- [SETUP.md](file:///Users/debdootmanna/Downloads/omniroute/SETUP.md): Step-by-step setup guide from scratch.
- [DOCKER.md](file:///Users/debdootmanna/Downloads/omniroute/DOCKER.md): Detailed Docker architecture, container roles, and volume mechanics.
- [COMMANDS.md](file:///Users/debdootmanna/Downloads/omniroute/COMMANDS.md): Operational command reference (start, stop, logs, update, purge).
- [TROUBLESHOOTING.md](file:///Users/debdootmanna/Downloads/omniroute/TROUBLESHOOTING.md): Problem diagnosis and recovery guide.
- [ARCHITECTURE.md](file:///Users/debdootmanna/Downloads/omniroute/ARCHITECTURE.md): Structural diagrams and data flow.
- [SECURITY.md](file:///Users/debdootmanna/Downloads/omniroute/SECURITY.md): Threat isolation, credential handling, and audit procedures.

---

## Official Links

- **Official Repository**: [https://github.com/cheaper-inference/OmniRoute](https://github.com/cheaper-inference/OmniRoute)
- **Official Website**: [https://www.omniroute.online/](https://www.omniroute.online/)
- **Documentation**: [https://github.com/cheaper-inference/OmniRoute/tree/main/docs](https://github.com/cheaper-inference/OmniRoute/tree/main/docs)
