"""Run the actual agent against CyberOps' intentionally weak loopback demo.

This compatibility entry point delegates to the same workflow as
``python3 run.py --lab``. A real, authenticated OmniRoute model is required;
automated tests are the only place where fake model responses are used.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cyberops.agent.cli import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main(["--lab"]))
