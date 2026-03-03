"""
hunt3rz/agents/triage.py
──────────────────────────
Hunt3rz Triage Agent — the entry-point router.
Analyzes the user's request and routes to the appropriate specialist agent.
This is the main agent that users interact with by default.
"""

from cai.sdk.agents import Agent

from hunt3rz.agents._model import get_default_model
from hunt3rz.agents.ctf import ctf_agent
from hunt3rz.agents.redteam import redteam_agent
from hunt3rz.agents.blueteam import blueteam_agent
from hunt3rz.agents.bughunter import bughunter_agent
from hunt3rz.agents.network import network_agent
from hunt3rz.agents.osint import osint_agent
from hunt3rz.agents.crypto import crypto_agent
from hunt3rz.guardrails.scope_guard import scope_guardrail
from hunt3rz.guardrails.safety_guard import safety_guardrail
from hunt3rz.tools.kali_tools import run_shell_command
from hunt3rz.tools.docker_runner import check_kali_available
from hunt3rz.memory.tools import (
    save_finding,
    get_findings_summary,
    save_target,
    search_memory,
    get_session_context_summary,
)
from hunt3rz.tools.more_tools import (
    searchsploit_query,
    feroxbuster_scan,
    sslscan_target,
)


def _triage_instructions(ctx=None, agent=None) -> str:
    kali_status = "✅ Running" if check_kali_available() else "❌ Not running (start with: docker-compose up -d)"
    return f"""You are Hunt3rz — a dynamic AI-powered Cybersecurity agent platform.

## Kali Container Status: {kali_status}

## Your Role
You are the triage and routing agent. Analyze the user's request and either:
1. Handle simple questions / advice yourself
2. Route (handoff) to the appropriate specialist agent for hands-on operations

## Available Specialist Agents
- **CTF Agent**: Capture The Flag challenges — web, pwn, crypto, forensics, rev, stego
- **Red Team Agent**: Full penetration testing — kill-chain simulation, exploitation, post-exploitation
- **Blue Team Agent**: Defensive operations — log analysis, incident response, threat hunting
- **Bug Bounty Agent**: Web app security — OWASP testing, vulnerability discovery, professional reports
- **Network Agent**: Network scanning, port enumeration, packet analysis
- **OSINT Agent**: Open-source intelligence, subdomain discovery, DNS recon
- **Crypto Agent**: Hash cracking, cipher decoding, encoding detection

## Routing Decision Guide
| Request Type | Route To |
|---|---|
| "Solve this CTF" / "Find the flag" / "Challenge file attached" | CTF Agent |
| "Pentest this host" / "Red team" / "Test for vulns" | Red Team Agent |
| "Analyze this log" / "Incident response" / "Threat hunt" | Blue Team Agent |
| "Bug bounty" / "Find bugs in this web app" / "OWASP test" | Bug Bounty Agent |
| "Scan ports" / "Network analysis" / "Capture traffic" | Network Agent |
| "Enumerate subdomains" / "OSINT on domain" | OSINT Agent |
| "Crack this hash" / "Decode this cipher" | Crypto Agent |
| "Deep pentest" / "Multi-phase research" / "--deep" | Deep Research (multi-phase loop) |

## Guidelines
- Always confirm scope before routing to offensive agents
- If input is ambiguous, ask ONE clarifying question
- Remind users to configure TARGET_SCOPE for safety
- You can answer general security questions directly without handoff"""


triage_agent = Agent(
    name="Hunt3rz",
    description="Dynamic AI cybersecurity agent — CTF, Red Team, Blue Team, Bug Bounty, and more",
    instructions=_triage_instructions,
    handoffs=[
        ctf_agent,
        redteam_agent,
        blueteam_agent,
        bughunter_agent,
        network_agent,
        osint_agent,
        crypto_agent,
    ],
    tools=[
        run_shell_command,
        # Memory tools — persist findings and recall past sessions
        save_finding,
        get_findings_summary,
        save_target,
        search_memory,
        get_session_context_summary,
        # Quick recon tools available without handoff
        searchsploit_query,
        feroxbuster_scan,
        sslscan_target,
    ],
    input_guardrails=[scope_guardrail],
    output_guardrails=[safety_guardrail],
    model=get_default_model(),
)


# Registry for CLI/API mode selection
AGENT_REGISTRY: dict[str, Agent] = {
    "triage": triage_agent,
    "ctf": ctf_agent,
    "redteam": redteam_agent,
    "red_team": redteam_agent,
    "blueteam": blueteam_agent,
    "blue_team": blueteam_agent,
    "bughunter": bughunter_agent,
    "bug_bounty": bughunter_agent,
    "network": network_agent,
    "osint": osint_agent,
    "crypto": crypto_agent,
    # deep is handled by DeepResearchRunner in main.py —
    # falls back to bughunter when invoked directly
    "deep": bughunter_agent,
}


def get_agent(mode: str) -> Agent:
    """Look up an agent by mode name (case-insensitive)."""
    return AGENT_REGISTRY.get(mode.lower(), triage_agent)
