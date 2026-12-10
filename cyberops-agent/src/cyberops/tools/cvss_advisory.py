"""CVSS v4.0 scoring advisory — offline, deterministic, score-free (v0.2.1).

Implements the cvss-scoring-advisory skill's contract in code:
- refuses to proceed without an explicit vulnerability description stating
  attacker capability -> impact (hardening gaps are not scored);
- requires all 11 base metrics explicitly (nothing is guessed; operator-
  assumed values must be listed in `assumed`);
- assembles the canonical CVSS:4.0 vector and the FIRST calculator URL;
- NEVER computes or estimates the numeric score (FIRST calculator owns it).
"""

from __future__ import annotations

from ..errors import ToolError
from ..sanitize import sanitize_text

ORDER = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]
ALLOWED: dict[str, set[str]] = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "AT": {"N", "P"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "P", "A"},
    "VC": {"H", "L", "N"},
    "VI": {"H", "L", "N"},
    "VA": {"H", "L", "N"},
    "SC": {"H", "L", "N"},
    "SI": {"H", "L", "N"},
    "SA": {"H", "L", "N"},
}
CALCULATOR_BASE = "https://www.first.org/cvss/calculator/4.0#"


def build_vector(metrics: dict, description: str, assumed: list[str] | None = None) -> dict:
    desc = sanitize_text(description, 512)
    if len(desc) < 20:
        raise ToolError(
            "a vulnerability description stating attacker capability -> impact "
            "is required (min 20 chars); hardening gaps are not CVSS-scored")
    clean: dict[str, str] = {}
    for key in ORDER:
        value = str(metrics.get(key, "")).upper().strip()
        if not value:
            raise ToolError(f"missing required base metric {key} — supply it explicitly or refuse to score")
        if value not in ALLOWED[key]:
            raise ToolError(f"invalid value {value!r} for {key}; allowed: {sorted(ALLOWED[key])}")
        clean[key] = value
    assumed_keys = [str(a).upper() for a in (assumed or [])]
    for key in assumed_keys:
        if key not in ORDER:
            raise ToolError(f"assumed metric {key!r} is not a base metric")
    vector = "CVSS:4.0/" + "/".join(f"{k}:{clean[k]}" for k in ORDER)
    return {
        "vector": vector,
        "calculator_url": CALCULATOR_BASE + vector,
        "metrics": clean,
        "assumed_metrics": assumed_keys,
        "description": desc,
        "numeric_score_computed": False,
        "not_checked": [
            "numeric CVSS score (use the linked FIRST calculator; never estimated here)",
            "environmental/supplemental metrics (not supplied)",
            "whether the described weakness is exploitable in your deployment (operator-attested)",
        ],
    }
