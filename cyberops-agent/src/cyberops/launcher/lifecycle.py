"""Owned-process and optional OmniRoute lifecycle operations."""

from __future__ import annotations

import json
import os
import platform
import secrets
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from .config import LauncherConfig


class LifecycleError(RuntimeError):
    pass


class LifecycleController:
    def __init__(self, config: LauncherConfig, instance_id: str, token: str, record_state: bool = True):
        self.config = config
        self.instance_id = instance_id
        self.token = token
        self.state_path = config.state_path
        self.shutdown_callback = None
        self.startup_error = ""
        previous = self._read_state()
        self._state = previous if previous.get("instance_id") == instance_id else {}
        self._state.update({"instance_id": instance_id, "token": token,
                            "server_pid": os.getpid(), "started_at": self._state.get("started_at") or time.time()})
        if record_state:
            self._write_state()

    def _read_state(self) -> dict:
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write_state(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._state, indent=2), encoding="utf-8")
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        tmp.replace(self.state_path)

    def _compose(self, *args: str, timeout: int = 20) -> subprocess.CompletedProcess:
        return subprocess.run(["docker", "compose", "-f", self.config.omniroute_compose_file, *args],
                              cwd=str(Path(self.config.omniroute_compose_file).parent),
                              capture_output=True, text=True, timeout=timeout, check=False)

    def _validate_compose(self) -> None:
        """Validate config and reject published non-loopback ports or Redis ports."""
        result = self._compose("config", "--format", "json", timeout=20)
        if result.returncode:
            raise LifecycleError("OmniRoute Compose configuration is invalid; inspect its local configuration")
        try:
            doc = json.loads(result.stdout)
            services = doc["services"]
            app_ports = services["omniroute"].get("ports", [])
            redis_ports = services["redis"].get("ports", [])
        except (ValueError, KeyError, TypeError):
            raise LifecycleError("OmniRoute Compose configuration could not be checked safely") from None
        if redis_ports:
            raise LifecycleError("OmniRoute Compose would publish Redis; refusing unsafe startup")
        for port in app_ports:
            host_ip = port.get("host_ip") if isinstance(port, dict) else None
            if host_ip not in ("127.0.0.1", "::1"):
                raise LifecycleError("OmniRoute Compose contains a non-loopback published port; refusing startup")

    def docker_status(self) -> dict:
        docker = shutil.which("docker")
        if not docker:
            return {"installed": False, "running": False, "detail": "Docker CLI not found"}
        try:
            result = subprocess.run([docker, "info", "--format", "{{.ServerVersion}}"],
                                    capture_output=True, text=True, timeout=4, check=False)
        except subprocess.TimeoutExpired:
            return {"installed": True, "running": False, "detail": "Docker readiness check timed out"}
        if result.returncode:
            return {"installed": True, "running": False, "detail": "Docker daemon is not responding"}
        return {"installed": True, "running": True, "detail": result.stdout.strip() or "Docker Engine ready"}

    def _start_docker_if_allowed(self) -> bool:
        if platform.system() != "Darwin" or not self.config.auto_start_docker:
            return False
        if not shutil.which("open"):
            return False
        app = subprocess.run(["open", "-a", "Docker"], capture_output=True, text=True, timeout=10)
        return app.returncode == 0

    def _wait_docker(self) -> None:
        deadline = time.monotonic() + self.config.startup_timeout_seconds
        while time.monotonic() < deadline:
            status = self.docker_status()
            if status["running"]:
                return
            time.sleep(1)
        raise LifecycleError("Docker Engine did not become ready before the startup timeout")

    def omniroute_health(self, timeout: float = 2.0) -> dict:
        try:
            request = urllib.request.Request(self.config.omniroute_health_url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                if not 200 <= response.status < 300:
                    return {"available": False, "detail": f"health endpoint returned HTTP {response.status}"}
                body = response.read(32769)
                if len(body) > 32768:
                    return {"available": False, "detail": "health response exceeded 32 KiB"}
                return {"available": True, "detail": "OmniRoute health endpoint responding"}
        except (OSError, urllib.error.URLError, TimeoutError) as exc:
            return {"available": False, "detail": f"OmniRoute health unavailable ({type(exc).__name__})"}

    def compose_status(self) -> dict:
        docker = self.docker_status()
        if not docker["running"]:
            return {"containers_present": False, "started_by_launcher": bool(self._state.get("omni_started_by_launcher")),
                    "healthy": False}
        if not Path(self.config.omniroute_compose_file).is_file():
            return {"containers_present": False, "started_by_launcher": False, "healthy": False,
                    "detail": "Compose file missing"}
        try:
            result = self._compose("ps", "-q", timeout=8)
            present = bool(result.returncode == 0 and result.stdout.strip())
        except (OSError, subprocess.TimeoutExpired):
            present = False
        health = self.omniroute_health()
        return {"containers_present": present, "started_by_launcher": bool(self._state.get("omni_started_by_launcher")),
                "healthy": health["available"], "detail": health["detail"]}

    def start_omniroute(self) -> dict:
        status = self.compose_status()
        if status["healthy"]:
            return {**status, "changed": False, "detail": "OmniRoute already healthy; existing service left running"}
        if status["containers_present"]:
            raise LifecycleError("OmniRoute containers already exist but are unhealthy; left unchanged")
        if not shutil.which("docker"):
            raise LifecycleError("Docker CLI not installed; install Docker Desktop or leave OmniRoute disabled")
        if not self.docker_status()["running"]:
            if not self._start_docker_if_allowed():
                raise LifecycleError("Docker Engine is stopped. Enable auto_start_docker in cyberops.json or start Docker Desktop manually")
            self._wait_docker()
        self._validate_compose()
        up = self._compose("up", "-d", timeout=120)
        if up.returncode:
            raise LifecycleError("OmniRoute failed to start; inspect launcher logs and Docker Compose status")
        self._state["omni_started_by_launcher"] = True
        self._write_state()
        deadline = time.monotonic() + self.config.startup_timeout_seconds
        while time.monotonic() < deadline:
            health = self.omniroute_health()
            if health["available"]:
                return {"containers_present": True, "started_by_launcher": True,
                        "healthy": True, "changed": True, "detail": "OmniRoute started and health check passed"}
            time.sleep(1)
        # Roll back only the Compose project this controller brought up.
        self.stop_omniroute()
        raise LifecycleError("OmniRoute started but its health endpoint did not become ready; owned Compose project stopped")

    def stop_omniroute(self) -> dict:
        if not self._state.get("omni_started_by_launcher"):
            return {"changed": False, "detail": "OmniRoute was not started by this launcher; left running"}
        result = self._compose("down", timeout=60)
        if result.returncode:
            raise LifecycleError("Could not stop the launcher-owned OmniRoute Compose project")
        self._state["omni_started_by_launcher"] = False
        self._write_state()
        return {"changed": True, "detail": "Stopped the Compose project started by this launcher"}

    def stop_server(self) -> dict:
        self.stop_omniroute()
        if self.shutdown_callback:
            self.shutdown_callback()
        return {"stopping": True, "detail": "CyberOps server is shutting down gracefully"}

    def start_configured_omniroute(self) -> None:
        if self.config.auto_start_omniroute and self.config.provider == "omniroute":
            try:
                self.start_omniroute()
            except LifecycleError as exc:
                self.startup_error = str(exc)

    def public_status(self) -> dict:
        docker = self.docker_status()
        omni = self.compose_status() if docker["running"] else {
            "containers_present": False,
            "started_by_launcher": bool(self._state.get("omni_started_by_launcher")),
            **self.omniroute_health(),
        }
        return {"instance_id": self.instance_id, "server_pid": os.getpid(),
                "server": "healthy", "docker": docker, "omniroute": omni,
                "omniroute_startup_error": self.startup_error,
                "provider_selected": self.config.provider,
                "process_started_by_launcher": True}

    def owns_token(self, candidate: str) -> bool:
        return bool(candidate) and secrets.compare_digest(self.token, candidate)
