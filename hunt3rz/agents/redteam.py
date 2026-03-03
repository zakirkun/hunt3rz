"""
hunt3rz/agents/redteam.py
───────────────────────────
Red Team offensive security agent — full kill-chain penetration testing.
MITRE ATT&CK aligned simulation of a sophisticated threat actor.
"""

from pathlib import Path
from cai.sdk.agents import Agent

from hunt3rz.agents._model import get_default_model
from hunt3rz.agents.network import network_agent
from hunt3rz.agents.osint import osint_agent
from hunt3rz.guardrails.scope_guard import scope_guardrail
from hunt3rz.guardrails.safety_guard import safety_guardrail
from hunt3rz.tools.kali_tools import (
    nmap_scan,
    nmap_full_port_scan,
    masscan_scan,
    gobuster_dir,
    ffuf_fuzz,
    nikto_scan,
    sqlmap_scan,
    hydra_brute,
    hashcat_crack,
    john_crack,
    run_shell_command,
)
from hunt3rz.tools.web_tools import (
    subfinder_enum,
    httpx_probe,
    nuclei_scan,
    xsstrike_scan,
    wafw00f_detect,
    curl_request,
    whatweb_fingerprint,
)

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "redteam.txt"


def _redteam_instructions(ctx=None, agent=None) -> str:
    try:
        return _PROMPT_PATH.read_text(encoding="utf-8")
    except FileNotFoundError:
        return "You are a Red Team specialist. Conduct authorized penetration testing following the kill-chain methodology."


redteam_agent = Agent(
    name="Red Team Agent",
    description="Offensive security agent: full kill-chain pentest simulation (MITRE ATT&CK aligned)",
    handoff_description="Specialist for full-scope penetration testing, exploitation, and post-exploitation",
    instructions=_redteam_instructions,
    tools=[
        # Recon
        nmap_scan,
        nmap_full_port_scan,
        masscan_scan,
        whatweb_fingerprint,
        wafw00f_detect,
        # Subdomain & HTTP
        subfinder_enum,
        httpx_probe,
        # Web enum
        gobuster_dir,
        ffuf_fuzz,
        nikto_scan,
        # Exploitation
        sqlmap_scan,
        xsstrike_scan,
        nuclei_scan,
        # Credential attacks
        hydra_brute,
        hashcat_crack,
        john_crack,
        # Post-exploitation shell
        run_shell_command,
        # Raw HTTP
        curl_request,
    ],
    handoffs=[
        network_agent,  # For deep network analysis / lateral movement
        osint_agent,    # For external recon phase
    ],
    input_guardrails=[scope_guardrail],
    output_guardrails=[safety_guardrail],
    model=get_default_model(),
)
