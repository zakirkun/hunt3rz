"""
hunt3rz/agents/_model.py
─────────────────────────
Shared model factory for all hunt3rz agents.
Supports Claude (primary) and OpenAI (fallback) via OpenAI-compatible API.
"""

import os
import httpx
from openai import AsyncOpenAI
from cai.sdk.agents import OpenAIChatCompletionsModel, set_tracing_disabled

from hunt3rz.config import settings

# Disable OpenAI tracing when using non-OpenAI keys to avoid auth errors
if not settings.openai_api_key:
    set_tracing_disabled(True)


def make_claude_model(model: str | None = None) -> OpenAIChatCompletionsModel:
    """
    Create an OpenAIChatCompletionsModel configured for Anthropic Claude
    via the OpenAI-compatible API endpoint.
    """
    model_name = model or settings.primary_model
    return OpenAIChatCompletionsModel(
        model=model_name,
        openai_client=AsyncOpenAI(
            base_url="https://api.anthropic.com/v1",
            api_key=settings.anthropic_api_key or "no-key",
            http_client=httpx.AsyncClient(timeout=httpx.Timeout(180.0)),
            default_headers={
                "anthropic-version": "2023-06-01",
                "anthropic-beta": "messages-2023-12-15",
            },
        ),
    )


def make_openai_model(model: str | None = None) -> OpenAIChatCompletionsModel:
    """
    Create an OpenAIChatCompletionsModel configured for OpenAI.
    """
    model_name = model or settings.fallback_model
    return OpenAIChatCompletionsModel(
        model=model_name,
        openai_client=AsyncOpenAI(
            api_key=settings.openai_api_key or "no-key",
            http_client=httpx.AsyncClient(timeout=httpx.Timeout(180.0)),
        ),
    )


def get_default_model(model_override: str | None = None) -> OpenAIChatCompletionsModel:
    """
    Return the best available model based on configured API keys.
    Priority: Claude (Anthropic) > OpenAI.
    Optionally accepts a model override string like 'gpt-4o' or 'claude-3-opus-...'
    """
    if model_override:
        if "claude" in model_override.lower():
            return make_claude_model(model_override)
        return make_openai_model(model_override)

    if settings.anthropic_api_key:
        return make_claude_model()
    if settings.openai_api_key:
        return make_openai_model()
    # Fallback: attempt with default — will fail at runtime if no key
    return make_claude_model()
