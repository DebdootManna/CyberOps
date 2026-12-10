# Command Reference — OmniRoute

This guide contains everyday operational commands for managing OmniRoute with Docker Compose.

---

## Daily Operations

### 1. Start OmniRoute
Starts both Redis and OmniRoute in the background:
```bash
docker compose -f docker-compose.selfhost.yml up -d
```

### 2. Stop OmniRoute (Data Preserved)
Gracefully stops containers without removing any data:
```bash
docker compose -f docker-compose.selfhost.yml stop
```

### 3. Restart OmniRoute
Restarts running containers:
```bash
docker compose -f docker-compose.selfhost.yml restart
```

### 4. Check Status and Health
Displays container status, health state, and port mappings:
```bash
docker compose -f docker-compose.selfhost.yml ps
```

### 5. Inspect Container Resource Usage
Monitors live CPU and Memory consumption (typically ~430 MB total):
```bash
docker stats omniroute omniroute-redis --no-stream
```

---

## Logs & Diagnostics

### View Real-Time Logs
Follow live output from all services:
```bash
docker compose -f docker-compose.selfhost.yml logs -f
```

### View Application Logs Only
Follow output from the OmniRoute gateway container:
```bash
docker compose -f docker-compose.selfhost.yml logs -f omniroute
```

### View Redis Logs Only
```bash
docker compose -f docker-compose.selfhost.yml logs -f redis
```

### Execute Shell inside Container
```bash
docker exec -it omniroute /bin/sh
```

---

## Updates & Image Maintenance

### Pull Latest Official Images
Pulls the latest versions without affecting data:
```bash
docker compose -f docker-compose.selfhost.yml pull
```

### Apply Updated Image
Recreates the container using the freshly pulled image:
```bash
docker compose -f docker-compose.selfhost.yml up -d
```

---

## Safe Removal & Cleanup

> [!IMPORTANT]
> The commands below are categorized into non-destructive and destructive operations. Always read carefully before executing.

### Option A: Stop & Remove Containers (Preserves All Data)
Stops containers and removes the Docker bridge network. Your `./data` folder and Redis volume are **retained**:
```bash
docker compose -f docker-compose.selfhost.yml down
```

### Option B: Remove Containers & Images (Preserves Database & Settings)
Removes containers and downloaded OmniRoute images, keeping `./data`:
```bash
docker compose -f docker-compose.selfhost.yml down --rmi local
```

### Option C: Complete Removal (Deletes ALL Data)
> [!CAUTION]
> This permanently removes containers, networks, volumes, and local SQLite data. This cannot be undone.

1. Bring down containers and Docker volumes:
   ```bash
   docker compose -f docker-compose.selfhost.yml down -v --rmi all
   ```
2. Remove local persistent data directory:
   ```bash
   rm -rf data .env
   ```
