"""Controlled tool execution: allowlist + argv arrays + timeouts + caps.

This is the ONLY subprocess path in CyberOps. There is no API that accepts a
command string; callers pass a registered tool *name* and typed arguments.
Binaries are resolved to absolute paths at registration (skew is evidence:
callers record binary+version). `shell=True` does not exist here.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable

from ..errors import ToolError


@dataclass
class BinaryResult:
    binary: str
    version_string: str
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    truncated: bool = False


@dataclass
class _BinarySpec:
    name: str
    path: str
    version_args: tuple[str, ...] = ("-v",)


class ToolExecutor:
    def __init__(self, max_output_chars: int = 262_144):
        self._binaries: dict[str, _BinarySpec] = {}
        self._callables: dict[str, Callable] = {}
        self.max_output_chars = max_output_chars

    # -- registration -------------------------------------------------------
    def register_binary(self, name: str, binary: str, version_args: tuple[str, ...] = ("-v",)) -> str:
        path = shutil.which(binary)
        if not path:
            raise ToolError(f"tool {name!r}: binary {binary!r} not found on PATH")
        self._binaries[name] = _BinarySpec(name=name, path=os.path.abspath(path), version_args=version_args)
        return self._binaries[name].path

    def register_callable(self, name: str, fn: Callable) -> None:
        """Register an in-process tool (typed args -> result dict). Same policy gate."""
        self._callables[name] = fn

    @property
    def registered(self) -> list[str]:
        return sorted(set(self._binaries) | set(self._callables))

    def binary_info(self, name: str) -> dict:
        spec = self._binaries.get(name)
        if spec:
            return {"name": name, "binary": spec.path, "version": self.version_of(name)}
        return {"name": name, "binary": "in-process (python stdlib)"}

    def version_of(self, name: str) -> str:
        spec = self._binaries[name]
        try:
            proc = subprocess.run(
                [spec.path, *spec.version_args], capture_output=True, text=True,
                timeout=5, shell=False, env={"PATH": os.environ.get("PATH", "")},
            )
            out = (proc.stdout or proc.stderr or "").strip().splitlines()
            return out[0][:128] if out else "unknown version"
        except (OSError, subprocess.SubprocessError):
            return "unknown version"

    # -- execution ----------------------------------------------------------
    def run_binary(self, name: str, args: list[str], timeout: float = 10.0) -> BinaryResult:
        spec = self._binaries.get(name)
        if spec is None:
            raise ToolError(f"tool {name!r} is not on the allowlist (registered: {self.registered})")
        argv = [str(a) for a in args]
        for a in argv:
            if "\x00" in a:
                raise ToolError("argument contains NUL byte")
        try:
            proc = subprocess.run(
                [spec.path, *argv], capture_output=True, text=True, timeout=timeout,
                shell=False, env={"PATH": os.environ.get("PATH", "")},
            )
        except subprocess.TimeoutExpired as exc:
            raise ToolError(f"tool {name!r} timed out after {timeout}s") from exc
        except OSError as exc:
            raise ToolError(f"tool {name!r} could not execute: {exc}") from exc
        stdout = proc.stdout or ""
        truncated = len(stdout) > self.max_output_chars
        if truncated:
            stdout = stdout[: self.max_output_chars]
        return BinaryResult(
            binary=spec.path, version_string=self.version_of(name), argv=argv,
            returncode=proc.returncode, stdout=stdout,
            stderr=(proc.stderr or "")[:4096], truncated=truncated,
        )

    def run_callable(self, name: str, **kwargs):
        fn = self._callables.get(name)
        if fn is None:
            raise ToolError(f"tool {name!r} is not on the allowlist (registered: {self.registered})")
        return fn(**kwargs)
