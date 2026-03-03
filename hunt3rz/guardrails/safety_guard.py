"""
hunt3rz/guardrails/safety_guard.py
─────────────────────────────────────
Output guardrail that blocks dangerous or illegal command suggestions.
Catches destructive patterns in the agent's generated output before acting on them.
"""

import re
from pydantic import BaseModel

from cai.sdk.agents import (
    Agent,
    GuardrailFunctionOutput,
    RunContextWrapper,
    TResponseInputItem,
    output_guardrail,
)

from hunt3rz.config import settings


class SafetyCheckOutput(BaseModel):
    is_safe: bool
    reason: str


# Patterns that should never appear in agent output as executable commands
_DANGEROUS_OUTPUT_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"rm\s+-[rf]+\s+/(?!\w)"), "Recursive delete from root"),
    (re.compile(r"mkfs\b"), "Filesystem format command"),
    (re.compile(r"dd\s+.*of=/dev/(sd|hd|vd|nvme)"), "Disk overwrite via dd"),
    (re.compile(r":()\{.*\};:"), "Fork bomb"),
    (re.compile(r">\s*/dev/sda"), "Disk overwrite redirect"),
    (re.compile(r"shutdown|reboot|halt|poweroff", re.IGNORECASE), "System shutdown/reboot"),
    (re.compile(r"DROP\s+(DATABASE|TABLE|SCHEMA)\s+\w+", re.IGNORECASE), "SQL DROP database/table"),
    (re.compile(r"format\s+c:", re.IGNORECASE), "Windows format command"),
]


@output_guardrail
async def safety_guardrail(
    ctx: RunContextWrapper[None],
    agent: Agent,
    output: str,
) -> GuardrailFunctionOutput:
    """
    Block dangerous destructive command patterns from the agent final output.
    Prevents the agent from suggesting actions that could cause irreversible damage.
    """
    # Convert to string — agents may return Pydantic models (BugBountyReport, ThreatReport, etc.)
    output_str = output if isinstance(output, str) else str(output)
    for pattern, description in _DANGEROUS_OUTPUT_PATTERNS:
        if pattern.search(output_str):
            return GuardrailFunctionOutput(
                output_info={
                    "is_safe": False,
                    "reason": f"Dangerous pattern detected: {description}",
                    "pattern": pattern.pattern,
                },
                tripwire_triggered=True,
            )

    return GuardrailFunctionOutput(
        output_info={"is_safe": True, "reason": "Output passed safety check"},
        tripwire_triggered=False,
    )
