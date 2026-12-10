#!/usr/bin/env python3
"""CyberOps root launcher. All application logic remains in cyberops-agent."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "cyberops-agent" / "src"))

from cyberops.launcher.cli import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
