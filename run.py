#!/usr/bin/env python3
"""CyberOps root launcher. All application logic remains in cyberops-agent."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "cyberops-agent" / "src"))

if len(sys.argv) > 1 and sys.argv[1] in {
        "start", "stop", "restart", "status", "doctor", "setup", "logs", "_supervise"}:
    from cyberops.launcher.cli import main  # noqa: E402
else:
    from cyberops.agent.cli import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
