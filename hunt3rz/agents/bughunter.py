"""
hunt3rz/agents/bughunter.py
─────────────────────────────
Bug Bounty Hunter agent — OWASP-focused web application security testing.
Produces structured vulnerability reports ready for submission.
"""

from pathlib import Path
from pydantic import BaseModel
from cai.sdk.agents import Agent

from hunt3rz.agents._model import get_default_model
from hunt3rz.agents.osint import osint_agent
from hunt3rz.guardrails.scope_guard import scope_guardrail
from hunt3rz.guardrails.safety_guard import safety_guardrail
from hunt3rz.tools.kali_tools import (
    gobuster_dir,
    ffuf_fuzz,
    nikto_scan,
    sqlmap_scan,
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
from hunt3rz.tools.osint_tools import (
    enumerate_certs,
    dns_lookup,
    whois_lookup,
)

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "bughunter.txt"


class VulnerabilityFinding(BaseModel):
    """Structured bug bounty report finding."""
    title: str
    severity: str           # critical, high, medium, low, informational
    cvss_score: float
    cvss_vector: str
    affected_url: str
    vulnerability_type: str # SQLi, XSS, IDOR, SSRF, etc.
    steps_to_reproduce: list[str]
    impact: str
    remediation: str
    proof_of_concept: str   # Request/response or payload


class BugBountyReport(BaseModel):
    """Complete bug bounty hunting session report."""
    target: str
    total_findings: int
    critical: int
    high: int
    medium: int
    low: int
    informational: int
    findings: list[VulnerabilityFinding]
    attack_surface_summary: str
    subdomains_found: list[str]
    technologies_identified: list[str]


def _bughunter_instructions(ctx=None, agent=None) -> str:
    try:
        return _PROMPT_PATH.read_text(encoding="utf-8")
    except FileNotFoundError:
        return "You are a professional Bug Bounty hunter. Find and report vulnerabilities in web applications."


bughunter_agent = Agent(
    name="Bug Bounty Agent",
    description="OWASP-focused web application bug hunter producing professional vulnerability reports",
    handoff_description="Specialist for bug bounty hunting, web application vulnerabilities, and professional reporting",
    instructions=_bughunter_instructions,
    output_type=BugBountyReport,  # Structured report output
    tools=[
        # Asset discovery
        subfinder_enum,
        httpx_probe,
        enumerate_certs,
        dns_lookup,
        whois_lookup,
        # Fingerprinting
        whatweb_fingerprint,
        wafw00f_detect,
        # Web enumeration
        gobuster_dir,
        ffuf_fuzz,
        # Vulnerability scanning
        nuclei_scan,
        nikto_scan,
        # Targeted attacks
        sqlmap_scan,
        xsstrike_scan,
        # Manual testing
        curl_request,
        run_shell_command,
    ],
    handoffs=[
        osint_agent,  # For deep recon phase
    ],
    input_guardrails=[scope_guardrail],
    output_guardrails=[safety_guardrail],
    model=get_default_model(),
)
