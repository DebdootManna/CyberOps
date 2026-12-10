"""Run the existing FastAPI application under Uvicorn for the local dashboard."""

from __future__ import annotations

import os

from .config import LauncherConfig


def run_server(config: LauncherConfig, instance_id: str, token: str) -> int:
    try:
        import uvicorn
    except ImportError:
        return 2
    os.environ["CYBEROPS_PROJECT_ROOT"] = str(config.root)
    os.environ["CYBEROPS_LAUNCH_INSTANCE"] = instance_id
    os.environ["CYBEROPS_LAUNCH_TOKEN"] = token
    os.environ["CYBEROPS_LLM_PROVIDER"] = config.provider
    os.environ["CYBEROPS_OMNIROUTE_BASE_URL"] = config.omniroute_base_url
    from ..api.app import app
    if app is None:
        return 2
    lifecycle = getattr(app.state, "launcher", None)
    host = os.environ.get("CYBEROPS_INTERNAL_API_HOST", "127.0.0.1")
    port = int(os.environ.get("CYBEROPS_INTERNAL_API_PORT", config.api_port))
    server = uvicorn.Server(uvicorn.Config(app, host=host,
                                           port=port,
                                           log_level="warning", access_log=False))
    if lifecycle:
        lifecycle.shutdown_callback = lambda: setattr(server, "should_exit", True)
    server.run()
    return 0


def run_supervisor(config: LauncherConfig, instance_id: str, token: str) -> int:
    """Run the loopback control plane and its separately managed API child."""
    try:
        import uvicorn
    except ImportError:
        return 2
    from .supervisor import SupervisorController, create_supervisor_app

    os.environ["CYBEROPS_PROJECT_ROOT"] = str(config.root)
    controller = SupervisorController(config, instance_id, token)
    try:
        try:
            controller.start_app()
        except KeyboardInterrupt:
            controller.shutdown_services()
            return 130
        except Exception as exc:
            controller.startup_error = f"CyberOps API startup failed ({type(exc).__name__})"
        controller.start_monitor()
        app = create_supervisor_app(controller)
        server = uvicorn.Server(uvicorn.Config(app, host=config.dashboard_host,
                                               port=config.dashboard_port,
                                               log_level="warning", access_log=False))
        controller.shutdown_callback = lambda: setattr(server, "should_exit", True)
        server.run()
    except Exception as exc:
        print(f"CyberOps supervisor failed ({type(exc).__name__}).")
        return 1
    finally:
        controller.shutdown_services()
    return 0
