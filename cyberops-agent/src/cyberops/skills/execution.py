"""Skill execution resolution (v0.2): the only skill -> tool path.

The orchestrator must go through here. Resolution fails closed:
- unknown skill/capability            -> ToolError
- manifest tool != registered tool    -> ToolError (skills cannot name
  arbitrary executables; the engine's allowlist builders are keyed by the
  manifest tool name, and tests may inject a same capability-named fake)
- manifest tier != tool's tier        -> ToolError (a Tier-1 manifest cannot
  ride a Tier-2 tool, and vice versa)
- permission == deny                  -> ToolError
- permission == ask without approval  -> AuthorisationError (recorded by
  the engine as an approval refusal; no tool object is even constructed)

Tools are constructed by the engine's builder table, never by skill text.
SKILL.md prose has no execution authority in this application.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..errors import AuthorisationError, ToolError
from .registry import Skill, SkillRegistry


@dataclass
class ResolvedSkill:
    skill: Skill
    capability: str
    tool_name: str
    contact_tier: int
    permission: str
    needs_approval: bool


def resolve_skill(registry: SkillRegistry, capability: str, *,
                  approved: bool, tool_tier: int | None) -> ResolvedSkill:
    skill = registry.by_capability(capability)
    if skill is None:
        raise ToolError(f"no skill registered for capability {capability!r}; "
                        f"available: {registry.capabilities()}")
    m = skill.manifest
    if m.permission == "deny":
        raise ToolError(f"skill {skill.id!r} has permission=deny and will not run")
    needs_approval = m.permission == "ask"
    if needs_approval and not approved:
        raise AuthorisationError(
            f"skill {skill.id!r} requires explicit approval (permission=ask); "
            "pass approval (--approve-tier2 / approved=true). No contact made.")
    if tool_tier is not None and tool_tier != m.contact_tier:
        raise ToolError(
            f"tier mismatch for {skill.id!r}: manifest tier {m.contact_tier} "
            f"!= tool tier {tool_tier}; refusing (skill cannot widen its tier)")
    return ResolvedSkill(skill=skill, capability=m.capability or skill.id,
                         tool_name=m.tool, contact_tier=m.contact_tier,
                         permission=m.permission, needs_approval=needs_approval)
