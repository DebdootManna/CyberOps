"""Root launcher configuration. Contains preferences only, never secrets."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[4]
CONFIG_PATH = ROOT / "cyberops.json"
DEFAULTS = {
    "dashboard_host": "127.0.0.1", "dashboard_port": 8765,
    "api_port": 8766,
    "auto_open_browser": True, "auto_start_omniroute": False,
    "auto_start_docker": False, "startup_timeout_seconds": 45,
    "shutdown_timeout_seconds": 10, "health_check_interval_seconds": 5,
    "provider": "mock", "omniroute_base_url": "http://127.0.0.1:20128/v1",
    "omniroute_health_url": "http://127.0.0.1:20128/api/health",
    "omniroute_compose_file": "omniroute/docker-compose.selfhost.yml",
}


def validate_loopback_url(value: str, name: str) -> str:
    parts = urlsplit(value)
    try:
        port = parts.port
    except ValueError:
        raise ValueError(f"{name} has an invalid port") from None
    if (parts.scheme not in ("http", "https") or parts.username or parts.password
            or parts.hostname not in ("127.0.0.1", "localhost", "::1")
            or parts.query or parts.fragment or (port is not None and not 1 <= port <= 65535)):
        raise ValueError(f"{name} must use an exact loopback hostname and contain no credentials")
    return value


@dataclass
class LauncherConfig:
    root: Path
    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 8765
    api_port: int = 8766
    auto_open_browser: bool = True
    auto_start_omniroute: bool = False
    auto_start_docker: bool = False
    startup_timeout_seconds: int = 45
    shutdown_timeout_seconds: int = 10
    health_check_interval_seconds: int = 5
    provider: str = "mock"
    omniroute_base_url: str = "http://127.0.0.1:20128/v1"
    omniroute_health_url: str = "http://127.0.0.1:20128/api/health"
    omniroute_compose_file: str = "omniroute/docker-compose.selfhost.yml"

    @classmethod
    def load(cls, root: Path = ROOT) -> "LauncherConfig":
        root = root.resolve()
        raw = dict(DEFAULTS)
        path = root / "cyberops.json"
        if path.exists():
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise ValueError("cyberops.json must contain a JSON object")
            # Explicitly reject credentials and unknown settings.
            forbidden = [k for k in loaded if any(s in k.lower() for s in ("key", "secret", "token", "password"))]
            if forbidden:
                raise ValueError("secrets are environment-only; remove secret-like fields from cyberops.json")
            unknown = sorted(set(loaded) - set(DEFAULTS))
            if unknown:
                raise ValueError(f"unknown launcher setting(s): {', '.join(unknown)}")
            raw.update(loaded)
        if os.environ.get("CYBEROPS_LLM_PROVIDER"):
            raw["provider"] = os.environ["CYBEROPS_LLM_PROVIDER"]
        if os.environ.get("CYBEROPS_OMNIROUTE_BASE_URL"):
            raw["omniroute_base_url"] = os.environ["CYBEROPS_OMNIROUTE_BASE_URL"]
        if raw["provider"] not in ("mock", "omniroute"):
            raise ValueError("provider must be 'mock' or 'omniroute'")
        raw["dashboard_host"] = str(raw["dashboard_host"])
        if raw["dashboard_host"] not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("dashboard_host must be loopback (127.0.0.1, localhost, or ::1)")
        if isinstance(raw["dashboard_port"], bool):
            raise ValueError("dashboard_port must be an integer")
        raw["dashboard_port"] = int(raw["dashboard_port"])
        if not 1024 <= raw["dashboard_port"] <= 65535:
            raise ValueError("dashboard_port must be between 1024 and 65535")
        if isinstance(raw["api_port"], bool):
            raise ValueError("api_port must be an integer")
        raw["api_port"] = int(raw["api_port"])
        if not 1024 <= raw["api_port"] <= 65535 or raw["api_port"] == raw["dashboard_port"]:
            raise ValueError("api_port must be a valid port distinct from dashboard_port")
        for key, low, high in (("startup_timeout_seconds", 5, 180),
                               ("shutdown_timeout_seconds", 2, 60),
                               ("health_check_interval_seconds", 1, 60)):
            raw[key] = max(low, min(int(raw[key]), high))
        for key in ("auto_open_browser", "auto_start_omniroute", "auto_start_docker"):
            if not isinstance(raw[key], bool):
                raise ValueError(f"{key} must be true or false")
        raw["omniroute_base_url"] = validate_loopback_url(str(raw["omniroute_base_url"]), "omniroute_base_url")
        raw["omniroute_health_url"] = validate_loopback_url(str(raw["omniroute_health_url"]), "omniroute_health_url")
        expected_compose = (root / "omniroute" / "docker-compose.selfhost.yml").resolve()
        configured_compose = Path(str(raw["omniroute_compose_file"]))
        configured_compose = (root / configured_compose).resolve() if not configured_compose.is_absolute() else configured_compose.resolve()
        if configured_compose != expected_compose:
            raise ValueError("launcher service controls are restricted to the repository OmniRoute Compose file")
        raw["omniroute_compose_file"] = str(expected_compose)
        return cls(root=root, **raw)

    @property
    def app_root(self) -> Path:
        return self.root / "cyberops-agent"

    @property
    def state_dir(self) -> Path:
        return self.app_root / "data" / "launcher"

    @property
    def state_path(self) -> Path:
        return self.state_dir / "state.json"

    @property
    def log_path(self) -> Path:
        return self.state_dir / "launcher.log"

    def public_dict(self) -> dict:
        return {
            "dashboard_host": self.dashboard_host,
            "dashboard_port": self.dashboard_port,
            "api_port": self.api_port,
            "auto_open_browser": self.auto_open_browser,
            "auto_start_omniroute": self.auto_start_omniroute,
            "auto_start_docker": self.auto_start_docker,
            "provider": self.provider,
            "omniroute_base_url": self.omniroute_base_url,
            "model_configured": bool(os.environ.get("CYBEROPS_LLM_MODEL")),
            "api_key_configured": bool(os.environ.get("CYBEROPS_LLM_API_KEY")),
        }
