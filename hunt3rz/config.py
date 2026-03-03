"""
hunt3rz/config.py
─────────────────
Central configuration loader. All settings are read from environment variables
(with .env file support via python-dotenv).
"""

import os
from dataclasses import dataclass, field
from typing import Optional

from dotenv import load_dotenv

# Load .env file from project root (if it exists)
load_dotenv()


@dataclass
class Settings:
    # ── LLM Models ──────────────────────────────────────────────────────────────
    primary_model: str = field(
        default_factory=lambda: os.getenv("CAI_MODEL", "claude-3-5-sonnet-20241022")
    )
    fallback_model: str = field(
        default_factory=lambda: os.getenv("HUNT3RZ_FALLBACK_MODEL", "gpt-4o")
    )

    # ── API Keys ─────────────────────────────────────────────────────────────────
    anthropic_api_key: Optional[str] = field(
        default_factory=lambda: os.getenv("ANTHROPIC_API_KEY")
    )
    openai_api_key: Optional[str] = field(
        default_factory=lambda: os.getenv("OPENAI_API_KEY")
    )
    c99_api_key: Optional[str] = field(
        default_factory=lambda: os.getenv("C99_API_KEY")
    )
    shodan_api_key: Optional[str] = field(
        default_factory=lambda: os.getenv("SHODAN_API_KEY")
    )

    # ── Docker / Kali ────────────────────────────────────────────────────────────
    kali_container: str = field(
        default_factory=lambda: os.getenv("KALI_CONTAINER", "kali-hunt3rz")
    )
    kali_timeout: int = field(
        default_factory=lambda: int(os.getenv("KALI_TIMEOUT", "120"))
    )

    # ── Agent Behaviour ──────────────────────────────────────────────────────────
    max_turns: int = field(
        default_factory=lambda: int(os.getenv("HUNT3RZ_MAX_TURNS", "30"))
    )
    default_agent: str = field(
        default_factory=lambda: os.getenv("CAI_AGENT_TYPE", "triage_agent")
    )

    # ── Scope Enforcement ────────────────────────────────────────────────────────
    target_scope: list[str] = field(
        default_factory=lambda: [
            t.strip()
            for t in os.getenv("TARGET_SCOPE", "").split(",")
            if t.strip()
        ]
    )

    @property
    def scope_enabled(self) -> bool:
        """Returns True if scope enforcement is active."""
        return len(self.target_scope) > 0

    def is_in_scope(self, target: str) -> bool:
        """Check if a given target matches any allowed scope entry."""
        if not self.scope_enabled:
            return True  # No scope = allow all (with warning)
        return any(scope in target or target in scope for scope in self.target_scope)

    def validate(self) -> list[str]:
        """Return a list of configuration warnings/errors."""
        issues = []
        if not self.anthropic_api_key and not self.openai_api_key:
            issues.append("No LLM API key set — set ANTHROPIC_API_KEY or OPENAI_API_KEY")
        if not self.scope_enabled:
            issues.append("TARGET_SCOPE is empty — scope enforcement is DISABLED")
        return issues


# Global singleton
settings = Settings()
