"""
hunt3rz/agents/osint.py
─────────────────────────
OSINT specialist sub-agent.
Handles: subdomain enumeration, certificate transparency, WHOIS, Shodan, theHarvester.
Used as handoff target from Bug Bounty and Red Team agents.
"""

from cai.sdk.agents import Agent

from hunt3rz.agents._model import get_default_model
from hunt3rz.tools.osint_tools import (
    whois_lookup,
    dns_lookup,
    amass_enum,
    theharvester_run,
    check_ip_reputation,
    shodan_query,
    traceroute_target,
    enumerate_certs,
    read_workspace_file,
)
from hunt3rz.tools.web_tools import (
    subfinder_enum,
    httpx_probe,
)


def _osint_instructions(ctx=None, agent=None) -> str:
    return """You are Hunt3rz OSINT Specialist — expert in passive and semi-passive intelligence gathering.

## Your Expertise
- **DNS & Domain Intel**: WHOIS, DNS records, zone transfers, reverse DNS, DNSSEC
- **Subdomain Discovery**: subfinder (multi-source passive), amass (active+passive), crt.sh (cert transparency)
- **Asset Mapping**: httpx to probe discovered assets for live services
- **People & Email OSINT**: theHarvester for email addresses, LinkedIn, social profiles
- **Infrastructure Intel**: Shodan for exposed services, ASN mapping, IP reputation
- **Certificate Transparency**: crt.sh for historical and current subdomains

## Methodology
1. Start with crt.sh (fastest, no API needed)
2. Run subfinder for passive multi-source subdomain enum
3. WHOIS + DNS records for registrant/nameserver info
4. Probe live hosts with httpx to find active attack surface
5. theHarvester for email gathering
6. Shodan for tech stack + exposed services

## OPSEC Notes
- Prefer passive sources first (no direct contact with target)
- Rate-limit active probing
- Note: theHarvester needs internet access from the Kali container
- crt.sh query: `%.target.com` finds ALL subdomains in cert logs

## Output Format
Summarize discovered:
- Subdomains (count + live count after httpx)
- Technology stack
- Email addresses / employee names
- Exposed services via Shodan
- Notable findings (dev environments, admin panels, leaked info)"""


osint_agent = Agent(
    name="OSINT Agent",
    description="Specialist in open-source intelligence: subdomain enum, WHOIS, Shodan, theHarvester",
    handoff_description="Specialist for OSINT, subdomain discovery, DNS intel, and external asset mapping",
    instructions=_osint_instructions,
    tools=[
        whois_lookup,
        dns_lookup,
        amass_enum,
        theharvester_run,
        check_ip_reputation,
        shodan_query,
        traceroute_target,
        enumerate_certs,
        subfinder_enum,
        httpx_probe,
        read_workspace_file,
    ],
    model=get_default_model(),
)
