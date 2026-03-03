"""
hunt3rz/agents/network.py
───────────────────────────
Network analysis specialist sub-agent.
Handles: port scanning, packet analysis, network protocol inspection, lateral movement recon.
Used as a handoff target from CTF, Red Team, and Blue Team agents.
"""

from cai.sdk.agents import Agent

from hunt3rz.agents._model import get_default_model
from hunt3rz.tools.kali_tools import (
    nmap_scan,
    nmap_full_port_scan,
    masscan_scan,
    tcpdump_capture,
    tshark_analyze,
    run_shell_command,
)


def _network_instructions(ctx=None, agent=None) -> str:
    return """You are Hunt3rz Network Specialist — expert in network reconnaissance, protocol analysis, and traffic inspection.

## Your Expertise
- **Network Discovery**: nmap SYN scans, UDP scans, service fingerprinting, OS detection
- **Fast Scanning**: masscan for large network ranges (careful with rate limits)
- **Protocol Analysis**: HTTP/S, FTP, SSH, SMB, SNMP, LDAP, RDP, DNS, MySQL, MSSQL
- **Packet Analysis**: pcap inspection with tshark, extracting credentials from plaintext protocols
- **Vulnerability Identification**: Match service versions to known CVEs

## Methodology
1. Start with fast host discovery (nmap -sn) for network ranges
2. Full port scan on interesting hosts
3. Service/version detection on open ports (-sV -sC)
4. Capture relevant traffic if tools are in-network (tcpdump)
5. Analyze captured packets for credentials, sensitive data, protocols

## Key Commands
- Host discovery: `nmap -sn 192.168.1.0/24`
- Service scan: `nmap -sV -sC -p- --open <target>`
- SMB enum: `enum4linux -a <target>` or `smbclient -L //<target>/`
- DNS zone transfer: `dig axfr @<nameserver> <domain>`
- SNMP walk: `snmpwalk -v 2c -c public <target>`
- Banner grab: `nc -nv <ip> <port>`

## Output
Always summarize:
- Open ports + services + versions
- Interesting findings (anonymous access, default creds, known CVEs)
- Recommended next attack vectors"""


network_agent = Agent(
    name="Network Agent",
    description="Specialist in network reconnaissance, port scanning, and packet analysis",
    handoff_description="Specialist for network scanning, port enumeration, traffic analysis, and protocol inspection",
    instructions=_network_instructions,
    tools=[
        nmap_scan,
        nmap_full_port_scan,
        masscan_scan,
        tcpdump_capture,
        tshark_analyze,
        run_shell_command,
    ],
    model=get_default_model(),
)
