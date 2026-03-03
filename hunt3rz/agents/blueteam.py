"""
hunt3rz/agents/blueteam.py
────────────────────────────
Blue Team defensive security agent.
Focus: threat detection, log analysis, incident response, threat hunting.
"""

from pathlib import Path
from pydantic import BaseModel
from cai.sdk.agents import Agent

from hunt3rz.agents._model import get_default_model
from hunt3rz.tools.kali_tools import (
    tshark_analyze,
    tcpdump_capture,
    run_shell_command,
)
from hunt3rz.tools.osint_tools import (
    check_ip_reputation,
    dns_lookup,
    whois_lookup,
    read_workspace_file,
)

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "blueteam.txt"


class ThreatFinding(BaseModel):
    """Structured output for a single threat finding."""
    severity: str          # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    description: str
    indicators: list[str]  # IOCs: IPs, hashes, domains, user accounts
    mitre_techniques: list[str]  # e.g. ["T1053", "T1547"]
    recommendations: list[str]


class ThreatReport(BaseModel):
    """Structured threat analysis report output."""
    summary: str
    findings: list[ThreatFinding]
    timeline: list[str]   # Chronological event list
    affected_systems: list[str]


def _blueteam_instructions(ctx=None, agent=None) -> str:
    try:
        return _PROMPT_PATH.read_text(encoding="utf-8")
    except FileNotFoundError:
        return "You are a Blue Team security analyst. Detect, analyze, and respond to security threats."


blueteam_agent = Agent(
    name="Blue Team Agent",
    description="Defensive security: threat detection, log analysis, incident response, threat hunting",
    handoff_description="Specialist for incident response, log analysis, threat detection, and blue team operations",
    instructions=_blueteam_instructions,
    output_type=ThreatReport,   # Structured JSON output for reports
    tools=[
        # Packet analysis
        tshark_analyze,
        tcpdump_capture,
        # Threat intel
        check_ip_reputation,
        dns_lookup,
        whois_lookup,
        # Log analysis + evidence
        read_workspace_file,
        # General shell (grep through logs, check running processes, etc.)
        run_shell_command,
    ],
    model=get_default_model(),
)
