from cai.sdk.agents import function_tool
"""
hunt3rz/tools/osint_tools.py
──────────────────────────────
OSINT (Open Source Intelligence) tools: whois, amass, theHarvester, shodan.
Focus: External recon, asset discovery, threat intelligence.
"""

import os

from hunt3rz.tools.docker_runner import run_in_kali
from hunt3rz.config import settings


@function_tool
def whois_lookup(target: str) -> str:
    """
    Perform a WHOIS lookup on a domain or IP address.

    Args:
        target: Domain or IP to look up (e.g. 'example.com' or '8.8.8.8')

    Returns:
        WHOIS registration data including registrar, dates, nameservers
    """
    return run_in_kali(f"whois {target} 2>/dev/null | head -100")


@function_tool
def dns_lookup(target: str, record_type: str = "ANY") -> str:
    """
    Perform DNS record lookups using dig.

    Args:
        target: Domain to look up (e.g. 'example.com')
        record_type: DNS record type (ANY, A, AAAA, MX, NS, TXT, CNAME, SOA, PTR)

    Returns:
        DNS records for the target
    """
    return run_in_kali(f"dig {target} {record_type} +noall +answer 2>/dev/null")


@function_tool
def amass_enum(domain: str, passive_only: bool = True, timeout: int = 60) -> str:
    """
    Enumerate subdomains and ASN/infrastructure using OWASP Amass.

    Args:
        domain: Target domain (e.g. 'target.com')
        passive_only: If True, only use passive sources (no active probing)
        timeout: Maximum enumeration time in minutes

    Returns:
        Discovered subdomains and related infrastructure
    """
    mode_flag = "-passive" if passive_only else ""
    return run_in_kali(
        f"amass enum -d {domain} {mode_flag} -timeout {timeout} -silent 2>/dev/null | head -200",
        timeout=timeout * 60 + 30,
    )


@function_tool
def theharvester_run(
    domain: str,
    sources: str = "dnsdumpster,crtsh,hackertarget,certspotter",
    limit: int = 200,
) -> str:
    """
    Gather email addresses, subdomains, and other intel using theHarvester.

    Args:
        domain: Target domain to harvest data for
        sources: Comma-separated list of sources to use
        limit: Maximum results per source

    Returns:
        Harvested emails, subdomains, IPs and other intel
    """
    return run_in_kali(
        f"theHarvester -d {domain} -b {sources} -l {limit} 2>/dev/null"
    )


@function_tool
def check_ip_reputation(ip: str) -> str:
    """
    Check the reputation of an IP address using public threat intel sources.

    Args:
        ip: IP address to check (e.g. '192.168.1.1' or '8.8.8.8')

    Returns:
        IP reputation data including ASN, country, threat classification
    """
    return run_in_kali(
        f"curl -s 'https://ipapi.co/{ip}/json/' 2>/dev/null && "
        f"echo '---' && "
        f"curl -s 'https://api.abuseipdb.com/api/v2/check?ipAddress={ip}' "
        f"-H 'Accept: application/json' 2>/dev/null || "
        f"echo 'AbuseIPDB lookup requires API key'"
    )


@function_tool
def shodan_query(query: str) -> str:
    """
    Search Shodan for internet-exposed devices matching a query.
    Requires SHODAN_API_KEY to be set.

    Args:
        query: Shodan search query (e.g. 'apache country:ID port:80', 'hostname:target.com')

    Returns:
        Shodan search results with IP, port, service, and banner info
    """
    api_key = settings.shodan_api_key
    if not api_key:
        return "Shodan query requires SHODAN_API_KEY. Get one at https://shodan.io"
    return run_in_kali(
        f"shodan init {api_key} 2>/dev/null && "
        f"shodan search --fields ip_str,port,org,hostnames,os '{query}' 2>/dev/null | head -50"
    )


@function_tool
def traceroute_target(target: str) -> str:
    """
    Trace the network path to a target host.

    Args:
        target: Target host or IP address

    Returns:
        Traceroute output showing network hops
    """
    return run_in_kali(f"traceroute -n {target} 2>/dev/null")


@function_tool
def enumerate_certs(domain: str) -> str:
    """
    Enumerate SSL/TLS certificates for a domain via crt.sh (Certificate Transparency).

    Args:
        domain: Domain to search certificates for (e.g. 'target.com' or '%.target.com')

    Returns:
        Certificate transparency log entries showing subdomains and cert details
    """
    return run_in_kali(
        f"curl -s 'https://crt.sh/?q=%25.{domain}&output=json' 2>/dev/null | "
        f"python3 -c \"import json,sys; data=json.load(sys.stdin); "
        f"[print(e.get('name_value','')) for e in data]\" 2>/dev/null | sort -u | head -100"
    )


@function_tool
def read_workspace_file(filename: str) -> str:
    """
    Read the contents of a file from the shared workspace directory (/workspace).
    Use this to read tool output files, logs, or captured data.

    Args:
        filename: Filename inside the workspace (e.g. 'capture.pcap', 'results.txt')

    Returns:
        File contents or error message
    """
    return run_in_kali(f"cat /workspace/{filename} 2>/dev/null || echo 'File not found: {filename}'")
