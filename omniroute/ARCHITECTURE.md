# Deployment Architecture — OmniRoute

This document details the complete deployment topology of OmniRoute on macOS (Apple Silicon / ARM64).

---

## 1. System Topology & Boundary Isolation

```mermaid
flowchart TD
    subgraph Host["macOS Host (MacBook Air M2, 8 GB RAM)"]
        subgraph Browsers["Client Layer"]
            Browser["Web Browser (Safari / Chrome)"]
            DevTools["AI Clients (Cursor, Claude Code, Codex, curl)"]
        end

        subgraph Storage["Persistent Host Storage"]
            DataDir["./data (Project Root)<br/>• storage.sqlite<br/>• server.env (Keys)<br/>• logs & cache"]
            EnvFile[".env (Configuration & Secrets)"]
        end

        subgraph DockerDesktop["Docker Desktop Engine (Virtualization)"]
            subgraph BridgeNet["Bridge Network: omniroute_default"]
                OmniContainer["Container: omniroute<br/>• Image: diegosouzapw/omniroute:latest<br/>• Platform: linux/arm64<br/>• Next.js 16 + Node 26<br/>• Memory: ~407 MB RAM"]
                RedisContainer["Container: omniroute-redis<br/>• Image: redis:8.6.5-alpine<br/>• Platform: linux/arm64<br/>• Internal Port: 6379<br/>• Memory: ~20 MB RAM"]
            end
            RedisVol[("Named Volume: redis-data")]
        end
    end

    subgraph External["External Cloud / AI Providers"]
        OpenAI["OpenAI API"]
        Anthropic["Anthropic API"]
        Gemini["Google Gemini API"]
        Groq["Groq / Mistral / DeepSeek"]
    end

    %% Client communication
    Browser -->|"HTTP / WebSocket<br/>127.0.0.1:20128"| OmniContainer
    DevTools -->|"REST /v1 Requests<br/>127.0.0.1:20128 or :20129"| OmniContainer

    %% Container Inter-communication
    OmniContainer <-->|"Internal TCP<br/>redis:6379"| RedisContainer

    %% Volume mappings
    OmniContainer ---|"Bind Mount<br/>/app/data"| DataDir
    RedisContainer ---|"Volume Mount<br/>/data"| RedisVol

    %% External routing
    OmniContainer -->|"Outbound HTTPS (443)<br/>Proxied AI Invocations"| External
```

---

## 2. Key Architecture Characteristics

1. **Strict Loopback Binding (`127.0.0.1`)**:
   Neither OmniRoute nor Redis are exposed to your local network (LAN) or public interfaces. All host port bindings explicitly bind to the loopback address `127.0.0.1`.

2. **Isolated Storage Strategy**:
   - The application database (`storage.sqlite`) resides in the host project's `./data` directory via a Docker bind mount, guaranteeing easy inspection, zero risk of data loss across container teardown, and fast backups.
   - Redis writes RDB persistence snapshots to a Docker-managed named volume (`redis-data`).

3. **Inter-Service Communication**:
   OmniRoute talks to Redis through Docker's internal embedded DNS server (`redis://redis:6379`). The Redis port `6379` is completely unpublished to macOS, preventing any conflicts with any host Redis installations.

4. **Resource Footprint**:
   Total runtime RAM footprint is approximately **428 MB**, requiring less than 6% of the system memory on an 8 GB RAM MacBook Air M2.
