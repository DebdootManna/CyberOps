# Troubleshooting Guide — OmniRoute

This guide covers common issues, root causes, and verified fixes for running OmniRoute under Docker Desktop on macOS.

---

## 1. Docker Desktop Is Not Running

### Symptom
```
Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?
```

### Cause
Docker Desktop app on macOS is quit, updating, or paused.

### Solution
1. Open Spotlight (`Cmd + Space`), type `Docker`, and press Enter.
2. Wait until the whale icon in the macOS menu bar shows "Docker Desktop is running".
3. Verify via terminal:
   ```bash
   docker info
   ```

---

## 2. Port Conflict on Port 20128, 20129, or 20132

### Symptom
```
Error response from daemon: driver failed programming external connectivity on endpoint omniroute: Bind for 127.0.0.1:20128 failed: port is already allocated
```

### Cause
Another local process or zombie container is already using port `20128`.

### Solution
1. Identify the occupying process:
   ```bash
   lsof -i :20128
   ```
2. If another Docker container is using it:
   ```bash
   docker ps
   ```
3. If needed, customize the host ports in `.env` without modifying the container internals:
   ```env
   DASHBOARD_PORT=21128
   API_PORT=21129
   LIVE_WS_PORT=21132
   ```
4. Restart compose:
   ```bash
   docker compose -f docker-compose.selfhost.yml up -d
   ```

---

## 3. Apple Silicon (ARM64) Emulation / Performance Issues

### Symptom
High CPU usage, slow container response, or warnings regarding `linux/amd64` architecture emulation.

### Cause
Running an AMD64 image through Rosetta 2 emulation rather than native ARM64.

### Solution
The official image `diegosouzapw/omniroute:latest` provides native multi-architecture manifests (`linux/arm64` and `linux/amd64`).
1. Verify that your container is running native `arm64`:
   ```bash
   docker inspect omniroute --format '{{.Architecture}}'
   ```
   *Expected output:* `arm64`.
2. Ensure Docker Desktop Settings -> **General** -> **Use Rosetta for x86/amd64 emulation on Apple Silicon** is enabled if cross-compiling, though OmniRoute does not require emulation.

---

## 4. Permission Denied on `./data` (`EACCES`)

### Symptom
```
Error: EACCES: permission denied, open '/app/data/storage.sqlite'
```

### Cause
Docker container processes run as the unprivileged user `node` (UID 1000). If the host `./data` directory was created by root or has restrictive file permissions, write access is blocked.

### Solution
1. Fix ownership and permissions on host:
   ```bash
   chmod -R 775 ./data
   ```
2. Restart the deployment:
   ```bash
   docker compose -f docker-compose.selfhost.yml restart
   ```

---

## 5. API Authentication Error: `invalid_api_key`

### Symptom
Calling `/v1/models` or `/v1/chat/completions` returns:
```json
{"error":{"message":"Authentication required","type":"invalid_api_key","code":"invalid_api_key"}}
```

### Cause
OmniRoute enforces API key authentication for client calls to protect against unauthorized quota consumption.

### Solution
1. Open the dashboard at [http://127.0.0.1:20128](http://127.0.0.1:20128).
2. Go to **Settings** -> **API Keys** (or complete the initial setup wizard).
3. Generate a local OmniRoute API key (e.g., `sk-omni-...`).
4. Include the key in your requests:
   ```bash
   curl -H "Authorization: Bearer <your_omniroute_key>" http://127.0.0.1:20128/v1/models
   ```

---

## 6. Memory Limitation on 8 GB Mac

### Symptom
Container gets killed with exit code `137` (Out Of Memory / OOMKilled).

### Cause
Docker Desktop memory allocation limit is too low, or V8 engine memory ceiling exceeded.

### Solution
1. Open **Docker Desktop Settings** -> **Resources** -> **Memory**.
2. Ensure at least **2.0 GB - 3.0 GB** is allocated to Docker Desktop.
3. In `.env`, ensure `OMNIROUTE_MEMORY_MB=2048` is set.
