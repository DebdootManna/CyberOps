"""Skill discovery and selection, per the Agent Skills specification.

A skill is a folder `skills/<id>/` containing `SKILL.md` (YAML frontmatter +
Markdown body), an optional machine-readable `cyberops.json` manifest
(capability/tier/tool/triggers — this app's contract, not part of the spec),
and optional `references/`, `scripts/`, `assets/`. CyberOps-owned skills ship
NO bundled scripts: execution goes through allowlisted wrappers only.

Progressive disclosure: `list_metadata()` exposes name+description only;
`load_body()` returns the full instructions on activation. Validation follows
the spec (name == directory, kebab-case 1–64 chars, description 1–1024
chars, body <500 lines recommended) — stricter than OpenCode's runtime, by
design (see docs/research/AGENTSKILLSECOSYSTEM.md §4).

This app performs its OWN discovery. OpenCode's native skills are not assumed
to exist at CyberOps runtime; the same folders are also OpenCode-loadable via
the project-local opencode.jsonc `skills` array when developing with OpenCode.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..errors import SkillError

_NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")


@dataclass
class SkillManifest:
    capability: str = ""
    contact_tier: int = 0
    tool: str = ""
    permission: str = "allow"  # allow | ask | deny (mirrors OpenCode skill permission)
    triggers: list[str] = field(default_factory=list)
    excludes: list[str] = field(default_factory=list)
    # I/O contract (v0.2): executable skills must declare a `target` input
    # and at least one output; offline skills declare their evidence input.
    inputs: list[str] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)


@dataclass
class Skill:
    id: str
    name: str
    description: str
    path: Path
    manifest: SkillManifest = field(default_factory=SkillManifest)
    frontmatter: dict = field(default_factory=dict)
    body_lines: int = 0

    def metadata(self) -> dict:
        return {
            "id": self.id, "name": self.name, "description": self.description,
            "capability": self.manifest.capability, "contact_tier": self.manifest.contact_tier,
            "tool": self.manifest.tool, "permission": self.manifest.permission,
            "inputs": list(self.manifest.inputs), "outputs": list(self.manifest.outputs),
        }

    def load_body(self) -> str:
        text = self.path.read_text(encoding="utf-8")
        _meta, body = split_frontmatter(text)
        return body


def split_frontmatter(text: str) -> tuple[dict, str]:
    """Parse the small YAML subset used in frontmatter (scalars + nested
    scalar maps like metadata:). No PyYAML dependency for the core."""
    if not text.startswith("---"):
        return {}, text
    end = text.find("\n---", 3)
    if end == -1:
        raise SkillError("SKILL.md frontmatter is not terminated")
    block = text[3:end].strip("\n")
    body = text[end + 4:].lstrip("\n")
    data: dict = {}
    current_map: dict | None = None
    for line in block.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        if line.startswith("  ") and current_map is not None:
            key, _, value = line.strip().partition(":")
            current_map[key.strip()] = _scalar(value.strip())
            continue
        current_map = None
        key, _, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if value == "":
            current_map = {}
            data[key] = current_map
        else:
            data[key] = _scalar(value)
    return data, body


def _scalar(value: str):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def validate_skill(skill_dir: Path, skill_md: Path) -> Skill:
    meta, body = split_frontmatter(skill_md.read_text(encoding="utf-8"))
    name = str(meta.get("name", ""))
    description = str(meta.get("description", ""))
    skill_id = skill_dir.name
    errors: list[str] = []
    if not _NAME_RE.match(skill_id) or not (1 <= len(skill_id) <= 64):
        errors.append(f"directory name {skill_id!r} is not spec kebab-case (1-64 chars)")
    if name != skill_id:
        errors.append(f"frontmatter name {name!r} must match directory {skill_id!r} (spec)")
    if not (1 <= len(description) <= 1024):
        errors.append(f"description length {len(description)} outside spec range 1-1024")
    compat = str(meta.get("compatibility", ""))
    if len(compat) > 500:
        errors.append("compatibility field exceeds 500 chars (spec)")
    manifest = SkillManifest()
    manifest_path = skill_dir / "cyberops.json"
    if manifest_path.exists():
        try:
            raw = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest = SkillManifest(
                capability=str(raw.get("capability", "")),
                contact_tier=int(raw.get("contact_tier", 0)),
                tool=str(raw.get("tool", "")),
                permission=str(raw.get("permission", "allow")),
                triggers=[str(t) for t in raw.get("triggers", [])],
                excludes=[str(t) for t in raw.get("excludes", [])],
                inputs=[str(t) for t in raw.get("inputs", [])],
                outputs=[str(t) for t in raw.get("outputs", [])],
            )
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            errors.append(f"cyberops.json is malformed: {exc}")
    # --- I/O contract + consistency checks (v0.2, fail-closed at discovery) ---
    if not manifest.capability:
        errors.append("cyberops.json must declare capability")
    elif manifest.capability != skill_id:
        errors.append(f"manifest capability {manifest.capability!r} must equal skill id {skill_id!r}")
    if manifest.permission not in ("allow", "ask", "deny"):
        errors.append(f"manifest permission {manifest.permission!r} must be allow|ask|deny")
    if not (0 <= manifest.contact_tier <= 3):
        errors.append(f"manifest contact_tier {manifest.contact_tier} outside 0-3")
    if manifest.tool:
        if "target" not in manifest.inputs:
            errors.append("executable skill must declare inputs containing 'target'")
        if not manifest.outputs:
            errors.append("executable skill must declare outputs")
        if manifest.contact_tier < 1:
            errors.append("executable skill must declare contact_tier >= 1")
        if manifest.contact_tier >= 3:
            errors.append("Tier 3 skills are not permitted in phase 1 (no Tier-3 tool exists)")
    else:
        if manifest.contact_tier != 0:
            errors.append("offline skill (no tool) must declare contact_tier 0")
        if not manifest.inputs:
            errors.append("skill must declare inputs")
        if not manifest.outputs:
            errors.append("skill must declare outputs")
    if errors:
        raise SkillError(f"{skill_id}: " + "; ".join(errors))
    return Skill(
        id=skill_id, name=name, description=description, path=skill_md,
        manifest=manifest, frontmatter=meta, body_lines=body.count("\n") + 1,
    )


class SkillRegistry:
    def __init__(self, root: Path):
        self.root = Path(root)
        self._skills: dict[str, Skill] = {}

    def discover(self) -> list[Skill]:
        if not self.root.is_dir():
            raise SkillError(f"skills directory not found: {self.root}")
        found: list[Skill] = []
        for child in sorted(p for p in self.root.iterdir() if p.is_dir()):
            skill_md = child / "SKILL.md"
            if skill_md.exists():
                found.append(validate_skill(child, skill_md))
        self._skills = {s.id: s for s in found}
        return found

    def list_metadata(self) -> list[dict]:
        return [s.metadata() for s in self._skills.values()]

    def get(self, skill_id: str) -> Skill:
        try:
            return self._skills[skill_id]
        except KeyError as exc:
            raise SkillError(f"unknown skill {skill_id!r}; available: {sorted(self._skills)}") from exc

    def by_capability(self, capability: str) -> Skill | None:
        for s in self._skills.values():
            if s.manifest.capability == capability:
                return s
        return None

    def capabilities(self) -> list[str]:
        return sorted({s.manifest.capability for s in self._skills.values() if s.manifest.capability})

    def load_body(self, skill_id: str) -> str:
        return self.get(skill_id).load_body()

    def read_resource(self, skill_id: str, relative_path: str, *, max_bytes: int = 1_000_000) -> str:
        """Read one reviewed skill resource on demand without following escapes.

        Scripts are returned as text only; callers must never execute them.
        Symlinks resolving outside the selected skill directory are refused.
        """
        skill = self.get(skill_id)
        if not isinstance(relative_path, str) or not relative_path or "\\" in relative_path:
            raise SkillError("skill resource path must be a relative POSIX path")
        from pathlib import PurePosixPath
        rel = PurePosixPath(relative_path)
        if rel.is_absolute() or any(part in ("", ".", "..") for part in rel.parts):
            raise SkillError("skill resource path escapes its skill directory")
        root = skill.path.parent.resolve()
        candidate = (root / Path(*rel.parts)).resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            raise SkillError("skill resource resolves outside its skill directory") from None
        if not candidate.is_file():
            raise SkillError("skill resource is not a regular file")
        try:
            if candidate.stat().st_size > max_bytes:
                raise SkillError("skill resource exceeds the 1 MB limit")
            return candidate.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise SkillError("skill resource is not valid UTF-8 text") from None

    def warnings(self) -> list[str]:
        out = []
        for s in self._skills.values():
            if s.body_lines >= 500:
                out.append(f"{s.id}: body is {s.body_lines} lines (spec recommends <500)")
            if (s.path.parent / "scripts").exists() and any(
                    (s.path.parent / "scripts").iterdir()):
                out.append(f"{s.id}: bundled scripts/ present — CyberOps policy is wrappers-only; review required")
        return out
