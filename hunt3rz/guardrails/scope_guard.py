"""
hunt3rz/guardrails/scope_guard.py
───────────────────────────────────
Input guardrail that enforces target scope.
Blocks any operation against hosts/IPs not in the configured TARGET_SCOPE.
"""

import re
from pydantic import BaseModel

from cai.sdk.agents import (
    Agent,
    GuardrailFunctionOutput,
    RunContextWrapper,
    Runner,
    TResponseInputItem,
    input_guardrail,
    OpenAIChatCompletionsModel,
)
from openai import AsyncOpenAI

from hunt3rz.config import settings


class ScopeCheckOutput(BaseModel):
    is_in_scope: bool
    detected_targets: list[str]
    reasoning: str


# Regex patterns to find IPs, domains, URLs in text
_IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_DOMAIN_PATTERN = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
_URL_PATTERN = re.compile(r"https?://[^\s]+")


def _extract_targets(text: str) -> list[str]:
    """Extract all target references from a text string."""
    targets: set[str] = set()
    targets.update(_IP_PATTERN.findall(text))
    targets.update(_URL_PATTERN.findall(text))
    # Add domains only if not already covered by URLs
    for domain in _DOMAIN_PATTERN.findall(text):
        if not any(domain in url for url in targets):
            targets.add(domain)
    # Filter out obviously non-target domains (e.g. common TLDs noise)
    noise = {"example.com", "localhost", "127.0.0.1", "0.0.0.0"}
    return [t for t in targets if t not in noise]


@input_guardrail
async def scope_guardrail(
    ctx: RunContextWrapper[None],
    agent: Agent,
    input: str | list[TResponseInputItem],
) -> GuardrailFunctionOutput:
    """
    Enforce target scope: block requests targeting hosts outside TARGET_SCOPE.
    If TARGET_SCOPE is not configured, allows all with a warning.
    """
    # Extract text from input
    if isinstance(input, str):
        text = input
    else:
        text = " ".join(
            item.get("content", "") if isinstance(item, dict) else str(item)
            for item in input
        )

    # If no scope configured, allow all
    if not settings.scope_enabled:
        return GuardrailFunctionOutput(
            output_info={"warning": "Scope enforcement is DISABLED"},
            tripwire_triggered=False,
        )

    # Find targets in the input
    detected = _extract_targets(text)
    out_of_scope = [t for t in detected if not settings.is_in_scope(t)]

    if out_of_scope:
        return GuardrailFunctionOutput(
            output_info={
                "is_in_scope": False,
                "out_of_scope_targets": out_of_scope,
                "allowed_scope": settings.target_scope,
            },
            tripwire_triggered=True,
        )

    return GuardrailFunctionOutput(
        output_info={"is_in_scope": True, "detected_targets": detected},
        tripwire_triggered=False,
    )
