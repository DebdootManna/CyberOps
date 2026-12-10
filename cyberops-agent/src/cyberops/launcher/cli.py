"""Command-line lifecycle manager for the local CyberOps dashboard."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import venv
import webbrowser
from pathlib import Path

from .config import LauncherConfig, ROOT


def _url(config: LauncherConfig, path: str) -> str:
    host = "[::1]" if config.dashboard_host == "::1" else config.dashboard_host
    return f"http://{host}:{config.dashboard_port}{path}"


def _request(config: LauncherConfig, path: str, token: str = "", timeout: float = 2.0,
             method: str = "GET") -> dict | None:
    headers = {"Accept": "application/json"}
    if token:
        headers["X-CyberOps-Launcher"] = token
    try:
        request = urllib.request.Request(_url(config, path), data=b"{}" if method == "POST" else None,
                                         headers=headers, method=method)
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            data = resp.read(65537)
            return json.loads(data.decode("utf-8")) if len(data) <= 65536 else None
    except urllib.error.HTTPError as exc:
        try:
            data = exc.read(65537)
            payload = json.loads(data.decode("utf-8")) if len(data) <= 65536 else {}
            return {"_http_status": exc.code, **payload} if isinstance(payload, dict) else None
        except (OSError, ValueError):
            return {"_http_status": exc.code}
    except (OSError, urllib.error.URLError, TimeoutError, ValueError):
        return None


def _state(config: LauncherConfig) -> dict:
    try:
        value = json.loads(config.state_path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _python_for_start() -> Path:
    venv_python = ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    return venv_python if venv_python.exists() else Path(sys.executable)


def _python_version(python: Path) -> tuple[int, int, int] | None:
    try:
        result = subprocess.run(
            [str(python), "-c", "import sys; print('.'.join(map(str, sys.version_info[:3])))"],
            capture_output=True, text=True, timeout=5, check=False)
        if result.returncode:
            return None
        parts = tuple(int(part) for part in result.stdout.strip().split("."))
        return parts if len(parts) == 3 else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None


def _has_api(python: Path) -> bool:
    result = subprocess.run([str(python), "-c", "import fastapi, uvicorn"],
                            capture_output=True, text=True, timeout=10)
    return result.returncode == 0


def _start(config: LauncherConfig, foreground: bool = False) -> int:
    python = _python_for_start()
    version = _python_version(python)
    if not version or version < (3, 11, 0):
        print("CyberOps requires Python 3.11 or newer.", file=sys.stderr)
        return 2
    if not _has_api(python):
        print("Dashboard dependencies are missing. Run `python3 run.py setup` and confirm the local install.", file=sys.stderr)
        return 2
    existing = _request(config, "/api/supervisor/status")
    state = _state(config)
    if existing:
        if existing.get("instance_id") == state.get("instance_id"):
            if not existing.get("cyberops", {}).get("running"):
                started = _request(config, "/api/supervisor/app/start", timeout=config.startup_timeout_seconds + 5,
                                   method="POST")
                if not started or started.get("_http_status"):
                    detail = (started or {}).get("detail", "the API did not become healthy")
                    print(f"CyberOps manager is running, but the API could not start: {detail}", file=sys.stderr)
                    return 1
            print(f"CyberOps is ready at {_url(config, '/')}")
            if config.auto_open_browser:
                webbrowser.open(_url(config, "/"))
            return 0
        print("The configured dashboard port is already serving another service; leaving it untouched.", file=sys.stderr)
        return 2
    if state.get("instance_id") and not state.get("supervisor_pid"):
        print("A CyberOps supervisor startup is already being registered; leaving its state untouched.", file=sys.stderr)
        return 2
    orphan_pid = state.get("api_pid")
    if orphan_pid:
        try:
            os.kill(int(orphan_pid), 0)
        except (ProcessLookupError, ValueError, TypeError):
            pass
        except PermissionError:
            print("A recorded API process exists but is not owned by this user; refusing to replace its state.", file=sys.stderr)
            return 2
        else:
            print("The prior supervisor stopped while its API process remained. Refusing to replace the state or signal that process.", file=sys.stderr)
            return 2
    old_pid = state.get("supervisor_pid")
    if old_pid:
        try:
            os.kill(int(old_pid), 0)
        except (ProcessLookupError, ValueError, TypeError):
            try:
                config.state_path.unlink()
            except OSError:
                return 2
        except PermissionError:
            print("A recorded CyberOps process exists but is not owned by this user; refusing to replace its state.", file=sys.stderr)
            return 2
        else:
            print("A recorded supervisor process is still present but its health endpoint is unavailable; leaving it untouched.", file=sys.stderr)
            return 2
    config.state_dir.mkdir(parents=True, exist_ok=True)
    instance_id, token = secrets.token_hex(12), secrets.token_urlsafe(32)
    state = {"instance_id": instance_id, "token": token, "started_at": time.time(),
             "supervisor_pid": None, "api_pid": None, "omni_started_by_launcher": False}
    try:
        fd = os.open(config.state_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        print("Another launcher start is already in progress or owns the state file; refusing a duplicate start.", file=sys.stderr)
        return 2
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(state, indent=2))
    log = config.log_path.open("a", encoding="utf-8")
    env = os.environ.copy()
    env.pop("CYBEROPS_LAUNCH_TOKEN", None)
    env.pop("CYBEROPS_LAUNCH_INSTANCE", None)
    env["CYBEROPS_PROJECT_ROOT"] = str(config.root)
    env["CYBEROPS_LLM_PROVIDER"] = config.provider
    env["CYBEROPS_OMNIROUTE_BASE_URL"] = config.omniroute_base_url
    env["CYBEROPS_SUPERVISOR_INSTANCE"] = instance_id
    try:
        process = subprocess.Popen([str(python), str(config.root / "run.py"), "_supervise"],
                                   cwd=str(config.root), env=env, stdout=log, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL,
                                   start_new_session=(os.name != "nt" and not foreground))
    except OSError as exc:
        log.close()
        try:
            config.state_path.unlink()
        except OSError:
            pass
        print(f"Could not start the CyberOps server ({type(exc).__name__}).", file=sys.stderr)
        return 1
    deadline = time.monotonic() + config.startup_timeout_seconds
    while time.monotonic() < deadline:
        response = _request(config, "/api/supervisor/status")
        if response and response.get("instance_id") == instance_id:
            url = _url(config, "/")
            if not response.get("cyberops", {}).get("running"):
                detail = response.get("api_startup_error") or response.get("cyberops", {}).get("detail", "API is stopped")
                print(f"CyberOps manager is ready at {url}, but the assessment API is not healthy: {detail}", file=sys.stderr)
                if config.auto_open_browser:
                    webbrowser.open(url)
                return 1
            print(f"CyberOps is ready at {url}")
            if config.auto_open_browser:
                webbrowser.open(url)
            if foreground:
                try:
                    return process.wait()
                except KeyboardInterrupt:
                    print("\nStopping launcher-owned CyberOps services…")
                    _request(config, "/api/supervisor/shutdown", token=token, method="POST")
                    try:
                        process.wait(timeout=config.shutdown_timeout_seconds)
                    except subprocess.TimeoutExpired:
                        process.terminate()
                    return 0
            return 0
        if process.poll() is not None:
            print("CyberOps server exited during startup. Run `python3 run.py logs` for details.", file=sys.stderr)
            if _state(config).get("instance_id") == instance_id:
                try:
                    config.state_path.unlink()
                except OSError:
                    pass
            return 1
        time.sleep(0.25)
    print("CyberOps server did not become ready before startup timeout; requesting graceful stop.", file=sys.stderr)
    _request(config, "/api/supervisor/shutdown", token=token, method="POST")
    try:
        process.wait(timeout=config.shutdown_timeout_seconds)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)
    return 1


def _stop(config: LauncherConfig) -> int:
    state = _state(config)
    if not state.get("token") or not state.get("instance_id"):
        print("No launcher-owned CyberOps process is recorded; nothing was stopped.")
        return 0
    response = _request(config, "/api/supervisor/status")
    if not response or response.get("instance_id") != state.get("instance_id"):
        print("The recorded supervisor is not responding as this launcher instance; refusing to signal a possibly unrelated process.", file=sys.stderr)
        return 1
    result = _request(config, "/api/supervisor/shutdown", token=state["token"], method="POST")
    if not result:
        print("Could not request graceful shutdown. Check `python3 run.py logs`.", file=sys.stderr)
        return 1
    deadline = time.monotonic() + config.shutdown_timeout_seconds
    while time.monotonic() < deadline:
        if _request(config, "/api/supervisor/status") is None:
            print("CyberOps manager stopped. Evidence and configuration were preserved.")
            return 0
        time.sleep(0.25)
    print("Shutdown requested; supervisor is still draining. Check launcher logs.", file=sys.stderr)
    return 1


def _doctor(config: LauncherConfig) -> int:
    python = _python_for_start()
    print(f"OS: {platform.system()} {platform.machine()}")
    version = _python_version(python)
    print(f"Python: {'.'.join(map(str, version)) if version else 'unavailable'} ({python}; minimum 3.11)")
    print(f"Virtual environment: {'found' if (ROOT / '.venv').exists() else 'not created'}")
    print(f"Dashboard dependencies: {'available' if _has_api(python) else 'missing (run python3 run.py setup)'}")
    print(f"Docker CLI: {'found' if shutil.which('docker') else 'not found (optional unless OmniRoute is enabled)'}")
    if shutil.which("docker"):
        try:
            result = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                                    capture_output=True, text=True, timeout=4, check=False)
            ready = result.returncode == 0
            detail = result.stdout.strip() if ready else "Docker daemon is not responding"
            print(f"Docker Engine: {'ready' if ready else 'not ready'} ({detail})")
        except subprocess.TimeoutExpired:
            print("Docker Engine: readiness check timed out")
    else:
        print("Docker Engine: unavailable (optional unless OmniRoute is enabled)")
    print(f"Provider selected: {config.provider}")
    print(f"OmniRoute auto-start: {'enabled' if config.auto_start_omniroute else 'disabled'}")
    print(f"Dashboard bind: {config.dashboard_host}:{config.dashboard_port} (loopback required)")
    print(f"API child bind: 127.0.0.1:{config.api_port} (loopback only; manager proxy)")
    compose = Path(config.omniroute_compose_file)
    if shutil.which("docker") and compose.is_file():
        try:
            from .lifecycle import LifecycleController
            checker = LifecycleController(config, "doctor", "doctor", record_state=False)
            checker._validate_compose()
            print("OmniRoute Compose: valid and loopback-only")
        except Exception as exc:
            print(f"OmniRoute Compose: not safe to start ({exc})")
    return 0


def _setup(yes: bool = False) -> int:
    if not yes:
        try:
            answer = input("Create repository-local .venv and install cyberops-agent[api] from this checkout? [y/N] ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("y", "yes"):
            print("Setup cancelled; no files or packages were changed.")
            return 1
    target = ROOT / ".venv"
    if target.exists():
        print(f"Virtual environment already exists: {target}")
    else:
        venv.EnvBuilder(with_pip=True, clear=False).create(target)
    python = target / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    result = subprocess.run([str(python), "-m", "pip", "install", "-e", str(ROOT / "cyberops-agent") + "[api]"],
                            check=False)
    if result.returncode:
        print("Installation failed. The repository-local environment can be repaired with the same setup command.", file=sys.stderr)
        return result.returncode
    print("Setup complete. Start CyberOps with `python3 run.py`.")
    return 0


def _serve() -> int:
    try:
        import uvicorn
    except ImportError:
        print("Uvicorn is missing. Run `python3 run.py setup`.", file=sys.stderr)
        return 2
    from .config import LauncherConfig
    config = LauncherConfig.load(Path(os.environ.get("CYBEROPS_PROJECT_ROOT", ROOT)))
    from .server import run_server
    return run_server(config, os.environ.get("CYBEROPS_LAUNCH_INSTANCE", ""),
                      os.environ.get("CYBEROPS_LAUNCH_TOKEN", ""))


def _supervise() -> int:
    from .server import run_supervisor
    try:
        config = LauncherConfig.load(Path(os.environ.get("CYBEROPS_PROJECT_ROOT", ROOT)))
    except (OSError, ValueError) as exc:
        print(f"Launcher configuration error: {exc}", file=sys.stderr)
        return 2
    instance_id = os.environ.get("CYBEROPS_SUPERVISOR_INSTANCE", "")
    state = _state(config)
    if not instance_id or state.get("instance_id") != instance_id or not state.get("token"):
        print("Supervisor ownership state is missing or invalid.", file=sys.stderr)
        return 2
    state["supervisor_pid"] = os.getpid()
    tmp = config.state_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    try:
        tmp.chmod(0o600)
    except OSError:
        pass
    tmp.replace(config.state_path)
    return run_supervisor(config, instance_id, state["token"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Start and manage CyberOps locally")
    sub = parser.add_subparsers(dest="command")
    for name, help_text in (("start", "start CyberOps and open the local dashboard"),
                            ("stop", "gracefully stop launcher-owned CyberOps and OmniRoute"),
                            ("restart", "restart CyberOps"), ("status", "show local service status"),
                            ("doctor", "check local prerequisites and configuration"),
                            ("setup", "create .venv and install the optional local dashboard dependencies"),
                            ("logs", "show launcher and server logs")):
        item = sub.add_parser(name, help=help_text)
        if name == "setup":
            item.add_argument("--yes", action="store_true", help="confirm the local venv and dependency installation")
        if name == "logs":
            item.add_argument("--follow", action="store_true")
    raw_args = list(argv) if argv is not None else sys.argv[1:]
    if raw_args and raw_args[0] == "_serve":
        return _serve()
    if raw_args and raw_args[0] == "_supervise":
        return _supervise()
    args = parser.parse_args(raw_args)
    foreground_default = args.command is None
    command = args.command or "start"
    if command == "setup":
        return _setup(args.yes)
    try:
        config = LauncherConfig.load()
    except (OSError, ValueError) as exc:
        print(f"Launcher configuration error: {exc}", file=sys.stderr)
        return 2
    if command == "doctor":
        return _doctor(config)
    if command == "start":
        return _start(config, foreground=foreground_default)
    if command == "stop":
        return _stop(config)
    if command == "restart":
        state = _state(config)
        if not state.get("instance_id"):
            return _start(config)
        manager = _request(config, "/api/supervisor/status")
        if not manager:
            return _start(config)
        if manager.get("instance_id") != state.get("instance_id"):
            print("The configured dashboard port is serving another manager; refusing to restart it.", file=sys.stderr)
            return 2
        response = _request(config, "/api/supervisor/app/restart",
                            timeout=config.startup_timeout_seconds + config.shutdown_timeout_seconds + 5,
                            method="POST")
        if response and not response.get("_http_status"):
            print(f"CyberOps is ready at {_url(config, '/')}")
            if config.auto_open_browser:
                webbrowser.open(_url(config, "/"))
            return 0
        print((response or {}).get("detail", "CyberOps restart failed"), file=sys.stderr)
        return 1
    if command == "status":
        status = _request(config, "/api/supervisor/status")
        if status:
            print(json.dumps(status, indent=2, sort_keys=True))
            return 0
        print("CyberOps dashboard is not responding.")
        return 1
    if command == "logs":
        if not config.log_path.exists():
            print("No launcher logs yet.")
            return 0
        if args.follow:
            try:
                with config.log_path.open(encoding="utf-8") as fh:
                    fh.seek(0, os.SEEK_END)
                    while True:
                        line = fh.readline()
                        if line:
                            print(line, end="")
                        else:
                            time.sleep(0.2)
            except KeyboardInterrupt:
                return 0
        print(config.log_path.read_text(encoding="utf-8", errors="replace")[-20000:], end="")
        return 0
    return 2
