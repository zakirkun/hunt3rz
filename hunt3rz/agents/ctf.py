"""
hunt3rz/agents/ctf.py
───────────────────────
CTF (Capture The Flag) agent — multi-phase challenge solver.
Handles all CTF categories: Web, Pwn, Crypto, Forensics, Rev, OSINT, Stego.
"""

from pathlib import Path
from cai.sdk.agents import Agent

from hunt3rz.agents._model import get_default_model
from hunt3rz.agents.crypto import crypto_agent
from hunt3rz.agents.network import network_agent
from hunt3rz.tools.kali_tools import (
    nmap_scan,
    gobuster_dir,
    ffuf_fuzz,
    nikto_scan,
    sqlmap_scan,
    hashcat_crack,
    john_crack,
    tshark_analyze,
    tcpdump_capture,
    run_shell_command,
)
from hunt3rz.tools.web_tools import (
    wafw00f_detect,
    curl_request,
    xsstrike_scan,
    nuclei_scan,
)

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "ctf.txt"


def _ctf_instructions(ctx=None, agent=None) -> str:
    try:
        return _PROMPT_PATH.read_text(encoding="utf-8")
    except FileNotFoundError:
        return "You are a CTF specialist. Solve the given challenge using available tools."


ctf_agent = Agent(
    name="CTF Agent",
    description="Multi-category CTF solver: Web, Pwn, Crypto, Forensics, Reverse Engineering, OSINT, Stego",
    handoff_description="Specialist for Capture The Flag (CTF) challenge solving across all categories",
    instructions=_ctf_instructions,
    tools=[
        # Network recon
        nmap_scan,
        gobuster_dir,
        ffuf_fuzz,
        # Web
        nikto_scan,
        sqlmap_scan,
        wafw00f_detect,
        curl_request,
        xsstrike_scan,
        nuclei_scan,
        # Password / Hash
        hashcat_crack,
        john_crack,
        # Packet analysis
        tshark_analyze,
        tcpdump_capture,
        # Generic shell (for strings, xxd, file, binwalk, steghide, etc.)
        run_shell_command,
    ],
    handoffs=[
        crypto_agent,   # Handoff to crypto specialist for heavy crypto challenges
        network_agent,  # Handoff to network specialist for pcap/network challenges
    ],
    model=get_default_model(),
)
