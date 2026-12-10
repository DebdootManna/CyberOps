"""Loopback control plane supervising the optional CyberOps API child."""

import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlencode

from .config import LauncherConfig
from .csrf import browser_mutation_allowed
from .lifecycle import LifecycleController, LifecycleError


class SupervisorController:
    """Owns the local API process and the optional launcher-owned OmniRoute project."""

    def __init__(self, config: LauncherConfig, instance_id: str, token: str,
                 python: str | None = None):
        self.config = config
        self.instance_id = instance_id
        self.token = token
        self.csrf_token = secrets.token_urlsafe(32)
        self.python = python or sys.executable
        self.process: subprocess.Popen | None = None
        self._lock = threading.RLock()
        self.startup_error = ""
        self._monitor_stop = threading.Event()
        self._monitor_thread: threading.Thread | None = None
        self.shutdown_callback = None
        self.lifecycle = LifecycleController(config, instance_id, token)
        self._state = self.lifecycle._state
        self._state["supervisor_pid"] = os.getpid()
        self._write_state()

    def _write_state(self) -> None:
        self.lifecycle._state = self._state
        self.lifecycle._write_state()

    def _health(self, timeout: float = 0.5) -> bool:
        try:
            url = f"http://127.0.0.1:{self.config.api_port}/health"
            with urllib.request.urlopen(url, timeout=timeout) as response:
                payload = json.loads(response.read(8193).decode("utf-8"))
                return response.status == 200 and payload.get("status") == "ok"
        except (OSError, urllib.error.URLError, TimeoutError, ValueError):
            return False

    def _child_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env.update({
            "CYBEROPS_PROJECT_ROOT": str(self.config.root),
            "CYBEROPS_LLM_PROVIDER": self.config.provider,
            "CYBEROPS_OMNIROUTE_BASE_URL": self.config.omniroute_base_url,
            "CYBEROPS_INTERNAL_API_HOST": "127.0.0.1",
            "CYBEROPS_INTERNAL_API_PORT": str(self.config.api_port),
            "CYBEROPS_CSRF_TOKEN": self.csrf_token,
        })
        env.pop("CYBEROPS_LAUNCH_TOKEN", None)
        env.pop("CYBEROPS_LAUNCH_INSTANCE", None)
        return env

    def app_status(self) -> dict:
        process_alive = bool(self.process and self.process.poll() is None)
        healthy = process_alive and self._health()
        return {
            "running": healthy,
            "process_alive": process_alive,
            "started_by_launcher": process_alive,
            "pid": self.process.pid if process_alive else None,
            "detail": "API healthy" if healthy else
                      "API process is starting" if process_alive else "API stopped",
        }

    def start_app(self) -> dict:
        with self._lock:
            status = self.app_status()
            if status["running"]:
                return {**status, "changed": False}
            if status["process_alive"]:
                raise LifecycleError("CyberOps API process exists but is not healthy; leaving it unchanged")
            if self._health():
                raise LifecycleError("CyberOps internal API port is already serving an unmanaged process")

            self.startup_error = ""
            self.lifecycle.start_configured_omniroute()
            log = self.config.log_path.open("a", encoding="utf-8")
            try:
                self.process = subprocess.Popen(
                    [self.python, str(self.config.root / "run.py"), "_serve"],
                    cwd=str(self.config.root), env=self._child_env(),
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                    start_new_session=(os.name != "nt"),
                )
            except OSError as exc:
                log.close()
                raise LifecycleError(f"Could not start CyberOps API ({type(exc).__name__})") from None
            log.close()
            self._state["api_pid"] = self.process.pid
            self._write_state()

            deadline = time.monotonic() + self.config.startup_timeout_seconds
            while time.monotonic() < deadline:
                if self.process.poll() is not None:
                    self._state["api_pid"] = None
                    self._write_state()
                    raise LifecycleError("CyberOps API exited during startup; inspect `python3 run.py logs`")
                if self._health():
                    return {**self.app_status(), "changed": True}
                time.sleep(0.2)
            self.stop_app()
            raise LifecycleError("CyberOps API did not become healthy before the startup timeout")

    def stop_app(self) -> dict:
        with self._lock:
            process = self.process
            if not process or process.poll() is not None:
                self.process = None
                self._state["api_pid"] = None
                self._write_state()
                return {"running": False, "changed": False, "detail": "CyberOps API was already stopped"}
            process.terminate()
            try:
                process.wait(timeout=self.config.shutdown_timeout_seconds)
            except subprocess.TimeoutExpired:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
            self.process = None
            self._state["api_pid"] = None
            self._write_state()
            return {"running": False, "changed": True, "detail": "CyberOps API stopped gracefully"}

    def restart_app(self) -> dict:
        with self._lock:
            try:
                latest = LauncherConfig.load(self.config.root)
            except (OSError, ValueError) as exc:
                raise LifecycleError(f"Could not apply launcher settings ({type(exc).__name__})") from None
            # Listener addresses require a full supervisor restart. They are not
            # editable in the dashboard, but reject out-of-band changes safely.
            if (latest.dashboard_host, latest.dashboard_port, latest.api_port) != (
                    self.config.dashboard_host, self.config.dashboard_port, self.config.api_port):
                raise LifecycleError("dashboard/API ports changed; stop and restart the launcher from the terminal")
            self.config = latest
            self.lifecycle.config = latest
            self.stop_app()
            return self.start_app()

    def start_monitor(self) -> None:
        if self._monitor_thread and self._monitor_thread.is_alive():
            return
        self._monitor_stop.clear()
        self._monitor_thread = threading.Thread(target=self._monitor_loop,
                                                name="cyberops-health-monitor", daemon=True)
        self._monitor_thread.start()

    def _monitor_loop(self) -> None:
        while not self._monitor_stop.wait(self.config.health_check_interval_seconds):
            with self._lock:
                process = self.process
                alive = bool(process and process.poll() is None)
                healthy = alive and self._health(timeout=1.0)
                previous = self._state.get("api_healthy")
                if previous != healthy:
                    self._state["api_healthy"] = healthy
                    if alive and not healthy:
                        self.startup_error = "CyberOps API health check is failing"
                    elif healthy:
                        self.startup_error = ""
                    self._write_state()

    def public_status(self) -> dict:
        service = self.lifecycle.public_status()
        app = self.app_status()
        return {
            **service,
            "instance_id": self.instance_id,
            "server_pid": os.getpid(),
            "server": "healthy",
            "process_started_by_launcher": True,
            "cyberops": app,
            "api_startup_error": self.startup_error,
        }

    def shutdown_services(self) -> None:
        self._monitor_stop.set()
        if self._monitor_thread and self._monitor_thread is not threading.current_thread():
            self._monitor_thread.join(timeout=2)
        self.stop_app()
        self.lifecycle.stop_omniroute()
        self._state["supervisor_pid"] = None
        self._write_state()
        try:
            self.config.state_path.unlink()
        except OSError:
            pass

    def request_shutdown(self) -> None:
        callback = self.shutdown_callback
        if callback:
            timer = threading.Timer(0.2, callback)
            timer.daemon = True
            timer.start()

    def _proxy(self, path: str, query: str, method: str,
               headers: dict[str, str], body: bytes) -> tuple[int, bytes, str]:
        if method not in ("GET", "POST"):
            return 405, b'{"detail":"Method not allowed"}', "application/json"
        get_paths = ("health", "skills", "api/dashboard/")
        post_paths = ("commands", "assessments", "api/dashboard/assessments",
                      "api/dashboard/settings", "api/dashboard/report",
                      "api/dashboard/provider-check")
        allowed = (path in get_paths[:2] or path.startswith("skills/") or
                   path.startswith("api/dashboard/")) if method == "GET" else path in post_paths
        if not allowed:
            return 404, b'{"detail":"API route is not exposed by the local manager"}', "application/json"
        if len(body) > 1_000_000:
            return 413, b'{"detail":"Request body exceeded the local API limit"}', "application/json"
        if not self.app_status()["running"]:
            return 503, b'{"detail":"CyberOps API is stopped"}', "application/json"
        suffix = f"?{query}" if query else ""
        url = f"http://127.0.0.1:{self.config.api_port}/{path}{suffix}"
        outgoing = {k: v for k, v in headers.items() if k in ("Accept", "Content-Type")}
        if headers.get("Origin"):
            outgoing["Origin"] = f"http://127.0.0.1:{self.config.api_port}"
            outgoing["X-CyberOps-CSRF"] = self.csrf_token
        request = urllib.request.Request(url, data=body if method == "POST" else None,
                                         headers=outgoing, method=method)

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, response_headers, newurl):
                return None

        opener = urllib.request.build_opener(NoRedirect())
        try:
            with opener.open(request, timeout=180) as response:
                data = response.read(5_000_001)
                status = response.status
                content_type = response.headers.get("Content-Type", "application/json")
        except urllib.error.HTTPError as exc:
            data = exc.read(5_000_001)
            status = exc.code
            content_type = exc.headers.get("Content-Type", "application/json")
        except (urllib.error.URLError, OSError, TimeoutError):
            return 503, b'{"detail":"CyberOps API is unavailable"}', "application/json"
        if len(data) > 5_000_000:
            return 502, b'{"detail":"CyberOps API response exceeded the proxy limit"}', "application/json"
        return status, data, content_type


def create_supervisor_app(controller: SupervisorController):
    """Create the public loopback control plane and fixed API reverse proxy."""
    from fastapi import FastAPI, Header, HTTPException, Request
    from fastapi.responses import HTMLResponse, JSONResponse, Response
    from pathlib import Path
    from urllib.parse import urlsplit
    import secrets as _secrets

    @asynccontextmanager
    async def lifespan(_app):
        try:
            yield
        finally:
            controller.shutdown_services()

    app = FastAPI(title="CyberOps Local Manager", docs_url=None, redoc_url=None,
                  openapi_url=None, lifespan=lifespan)
    app.state.controller = controller
    app.state.csrf_token = controller.csrf_token

    @app.middleware("http")
    async def protect_browser_mutations(request, call_next):
        if request.method == "POST":
            origin = request.headers.get("origin", "")
            supplied = request.headers.get("x-cyberops-csrf", "")
            if origin or supplied:
                if not browser_mutation_allowed(origin, request.headers.get("host", ""),
                                                request.url.scheme, supplied, controller.csrf_token):
                    return JSONResponse(status_code=403, content={"detail": "Cross-origin request rejected"})
        return await call_next(request)

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard():
        page = (Path(__file__).resolve().parents[1] / "dashboard" / "index.html").read_text(encoding="utf-8")
        return HTMLResponse(page.replace("__CYBEROPS_CSRF__", controller.csrf_token),
                            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                                     "Referrer-Policy": "no-referrer"})

    @app.get("/api/supervisor/health")
    def supervisor_health():
        return {"status": "ok", "instance_id": controller.instance_id}

    @app.get("/api/supervisor/status")
    @app.get("/api/launcher/status")
    def status():
        return controller.public_status()

    @app.post("/api/supervisor/app/start")
    def start_app():
        try:
            return controller.start_app()
        except LifecycleError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None

    @app.post("/api/supervisor/app/stop")
    @app.post("/api/launcher/stop")
    def stop_app():
        return controller.stop_app()

    @app.post("/api/supervisor/app/restart")
    def restart_app():
        try:
            return controller.restart_app()
        except LifecycleError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None

    @app.post("/api/supervisor/shutdown")
    def shutdown(x_cyberops_launcher: str = Header(default="")):
        if not x_cyberops_launcher or not _secrets.compare_digest(
                x_cyberops_launcher, controller.token):
            raise HTTPException(status_code=403, detail="Launcher ownership token is invalid")
        controller.request_shutdown()
        return {"stopping": True, "detail": "CyberOps launcher is shutting down"}

    @app.post("/api/launcher/omniroute/start")
    def start_omniroute():
        try:
            return controller.lifecycle.start_omniroute()
        except LifecycleError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None

    @app.post("/api/launcher/omniroute/stop")
    def stop_omniroute(confirm: bool = False):
        if not confirm:
            raise HTTPException(status_code=400, detail="Confirmation is required to stop OmniRoute")
        try:
            return controller.lifecycle.stop_omniroute()
        except LifecycleError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None

    @app.api_route("/{path:path}", methods=["GET", "POST"], include_in_schema=False)
    async def proxy(path: str, request: Request):
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 1_000_000:
                return JSONResponse(status_code=413,
                                    content={"detail": "Request body exceeded the local API limit"})
        status, body, content_type = controller._proxy(
            path, request.url.query, request.method,
            {"Accept": request.headers.get("accept", "*/*"),
             "Content-Type": request.headers.get("content-type", ""),
             "Origin": request.headers.get("origin", ""),
             "X-CyberOps-CSRF": request.headers.get("x-cyberops-csrf", "")},
            bytes(body),
        )
        return Response(content=body, status_code=status, media_type=content_type.split(";", 1)[0])

    return app
