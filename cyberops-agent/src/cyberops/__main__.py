"""Entry point for ``python -m cyberops`` (delegates to the CLI)."""

from .agent.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
