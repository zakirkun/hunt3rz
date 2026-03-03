from cai.sdk.agents import function_tool
"""
hunt3rz/tools/web_tools.py
───────────────────────────
Web application security tools: subfinder, httpx, nuclei, xsstrike, wafw00f.
Focus: Bug bounty and web pentesting recon/attack phase.
"""

from hunt3rz.tools.docker_runner import run_in_kali


@function_tool
def subfinder_enum(domain: str, all_sources: bool = False, output_format: str = "") -> str:
    """
    Enumerate subdomains for a target domain using subfinder.

    Args:
        domain: Target domain to enumerate (e.g. 'target.com')
        all_sources: If True, use all passive sources (slower but more thorough)
        output_format: Output format ('json' for structured output, empty for plain text)

    Returns:
        List of discovered subdomains
    """
    sources_flag = "-all" if all_sources else ""
    fmt_flag = "-oJ /tmp/subfinder_out.json && cat /tmp/subfinder_out.json" if output_format == "json" else ""
    return run_in_kali(f"subfinder -d {domain} {sources_flag} -silent {fmt_flag}")


@function_tool
def httpx_probe(
    targets: str,
    ports: str = "80,443,8080,8443,8888",
    extra_flags: str = "",
) -> str:
    """
    Probe targets for live HTTP services (status, title, server header).

    Uses curl to check each host:port — works without projectdiscovery httpx.

    Args:
        targets: Single host/domain or comma-separated list
        ports: Comma-separated ports to probe
        extra_flags: Unused (kept for API compatibility)

    Returns:
        Live hosts with status code, server, title, and content size
    """
    script = (
        "for T in $(echo '" + targets + "' | tr ',' ' '); do "
        "for P in $(echo '" + ports + "' | tr ',' ' '); do "
        "PROTO=http; [ \"$P\" = \"443\" ] || [ \"$P\" = \"8443\" ] && PROTO=https; "
        "URL=\"$PROTO://$T:$P\"; "
        "RESP=$(curl -sk -o /tmp/_hpx_body -w \"%{http_code} %{size_download}\" "
        "--max-time 5 --connect-timeout 3 -L \"$URL\" 2>/dev/null); "
        "CODE=$(echo \"$RESP\" | awk '{print $1}'); "
        "[ -z \"$CODE\" ] || [ \"$CODE\" = \"000\" ] && continue; "
        "SRV=$(curl -skI --max-time 5 \"$URL\" 2>/dev/null | grep -i '^Server:' | head -1 | tr -d '\\r'); "
        "TTL=$(grep -oiP '(?<=<title>)[^<]+' /tmp/_hpx_body 2>/dev/null | head -1); "
        "SZ=$(echo \"$RESP\" | awk '{print $2}'); "
        "echo \"[$CODE] $URL | $SRV | Title: $TTL | Size: $SZ\"; "
        "done; done"
    )
    return run_in_kali(script)



@function_tool
def nuclei_scan(
    target: str,
    templates: str = "",
    severity: str = "medium,high,critical",
    rate_limit: int = 150,
) -> str:
    """
    Scan a target using nuclei vulnerability templates.

    Args:
        target: Target URL or host (e.g. 'https://target.com')
        templates: Template path or tag to use (e.g. 'cves', 'exposures', '/path/to/template.yaml')
        severity: Comma-separated severity levels to scan (e.g. 'high,critical')
        rate_limit: Requests per second limit

    Returns:
        Nuclei findings with severity and CVE details
    """
    tmpl_flag = f"-t {templates}" if templates else ""
    severity_flag = f"-severity {severity}" if severity else ""
    return run_in_kali(
        f"nuclei -u {target} {tmpl_flag} {severity_flag} -rate-limit {rate_limit} -silent -nc 2>/dev/null"
    )


@function_tool
def xsstrike_scan(url: str, crawl: bool = False, level: int = 2) -> str:
    """
    Scan a target URL for Cross-Site Scripting (XSS) vulnerabilities using XSStrike.

    Args:
        url: Target URL to test for XSS (e.g. 'http://target.com/search?q=test')
        crawl: If True, crawl the entire target for XSS points
        level: Fuzzing level (1-3)

    Returns:
        XSStrike output with found XSS vectors
    """
    crawl_flag = "--crawl" if crawl else ""
    return run_in_kali(
        f"cd /opt/XSStrike && python3 xsstrike.py -u '{url}' {crawl_flag} --level {level} 2>&1 | head -100"
    )


@function_tool
def wafw00f_detect(target: str) -> str:
    """
    Detect the presence and type of Web Application Firewall (WAF) on a target.

    Args:
        target: Target URL or domain to check (e.g. 'https://target.com')

    Returns:
        WAF detection results with WAF type if found
    """
    return run_in_kali(f"wafw00f {target} 2>/dev/null")


@function_tool
def curl_request(
    url: str,
    method: str = "GET",
    data: str = "",
    headers: str = "",
    follow_redirects: bool = True,
) -> str:
    """
    Make an HTTP request using curl.

    Args:
        url: Target URL
        method: HTTP method (GET, POST, PUT, DELETE, etc.)
        data: Request body data (for POST/PUT)
        headers: Additional headers in 'Key: Value' format, semicolon-separated
        follow_redirects: If True, follow HTTP redirects

    Returns:
        HTTP response body and status information
    """
    method_flag = f"-X {method}"
    data_flag = f"-d '{data}'" if data else ""
    redir_flag = "-L" if follow_redirects else ""
    header_flags = " ".join(f"-H '{h.strip()}'" for h in headers.split(";") if h.strip()) if headers else ""
    return run_in_kali(
        f"curl -s -i {redir_flag} {method_flag} {header_flags} {data_flag} '{url}' 2>&1 | head -200"
    )


@function_tool
def whatweb_fingerprint(target: str) -> str:
    """
    Fingerprint a web application's technology stack using WhatWeb.

    Args:
        target: Target URL or host

    Returns:
        Technology stack fingerprint results
    """
    return run_in_kali(f"whatweb -a 3 {target} 2>/dev/null")
