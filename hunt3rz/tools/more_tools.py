from cai.sdk.agents import function_tool
"""
hunt3rz/tools/more_tools.py
─────────────────────────────
Extended Kali Linux tool wrappers: metasploit, wpscan, enum4linux,
sslscan, feroxbuster, wfuzz, dnsx, smbmap, ldap tools, and more.
"""

from hunt3rz.tools.docker_runner import run_in_kali


# ─────────────────────────────────────────────────────────────────────────────
# WordPress & CMS
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def wpscan_scan(
    target: str,
    api_token: str = "",
    enumerate: str = "u,p,t,tt",
    aggressive: bool = False,
) -> str:
    """
    Scan a WordPress site using WPScan for vulnerabilities, users, plugins, and themes.

    Args:
        target: WordPress site URL (e.g. 'https://target.com')
        api_token: WPScan API token for CVE data (optional but recommended)
        enumerate: What to enumerate: u=users, p=plugins, t=themes, tt=timethumbs
        aggressive: If True, use aggressive detection mode (more requests)

    Returns:
        WPScan output with vulnerabilities, installed plugins/themes, and users
    """
    token_flag = f"--api-token {api_token}" if api_token else ""
    mode_flag = "--detection-mode aggressive" if aggressive else ""
    return run_in_kali(
        f"wpscan --url {target} --enumerate {enumerate} {token_flag} {mode_flag} "
        f"--no-banner --disable-tls-checks 2>/dev/null"
    )


# ─────────────────────────────────────────────────────────────────────────────
# SMB / Windows Enumeration
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def enum4linux_scan(target: str, flags: str = "-a") -> str:
    """
    Enumerate SMB/Windows shares, users, groups, and policies using enum4linux.

    Args:
        target: Target IP or hostname of a Windows/Samba server
        flags: enum4linux flags (-a=all, -U=users, -S=shares, -G=groups, -P=password policy)

    Returns:
        Enumeration output with users, shares, groups, and OS info
    """
    return run_in_kali(f"enum4linux {flags} {target} 2>/dev/null")


@function_tool
def smbmap_scan(
    target: str,
    username: str = "",
    password: str = "",
    domain: str = "",
) -> str:
    """
    Enumerate SMB shares and permissions using smbmap.

    Args:
        target: Target IP or hostname
        username: SMB username for authenticated access
        password: SMB password
        domain: Windows domain (optional)

    Returns:
        SMB share listing with read/write permissions
    """
    auth_flags = ""
    if username:
        auth_flags = f"-u {username}"
        if password:
            auth_flags += f" -p '{password}'"
        if domain:
            auth_flags += f" -d {domain}"
    else:
        auth_flags = "-u '' -p ''"
    return run_in_kali(f"smbmap {auth_flags} -H {target} 2>/dev/null")


@function_tool
def smbclient_list(target: str, username: str = "", password: str = "") -> str:
    """
    List SMB shares on a target server.

    Args:
        target: Target IP or hostname
        username: SMB username (empty for anonymous)
        password: SMB password

    Returns:
        List of available shares and initial access info
    """
    auth = f"-U '{username}%{password}'" if username else "-N"
    return run_in_kali(f"smbclient -L //{target} {auth} 2>/dev/null")


# ─────────────────────────────────────────────────────────────────────────────
# SSL/TLS Analysis
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def sslscan_target(target: str, port: int = 443) -> str:
    """
    Scan SSL/TLS configuration of a target server for weak ciphers and misconfigs.

    Args:
        target: Target hostname or IP
        port: TLS port to scan (default: 443)

    Returns:
        SSL/TLS configuration details: supported protocols, cipher suites, certificate info
    """
    return run_in_kali(f"sslscan --no-colour {target}:{port} 2>/dev/null")


@function_tool
def testssl_scan(target: str, port: int = 443) -> str:
    """
    Comprehensive SSL/TLS testing using testssl.sh.

    Args:
        target: Target hostname or IP
        port: Port to test (default 443)

    Returns:
        Full SSL/TLS assessment: vulnerabilities (POODLE, BEAST, ROBOT, etc.), certificates
    """
    return run_in_kali(
        f"testssl --color 0 --quiet {target}:{port} 2>/dev/null | head -150"
    )


# ─────────────────────────────────────────────────────────────────────────────
# Directory / Web Content Discovery
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def feroxbuster_scan(
    target: str,
    wordlist: str = "/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt",
    depth: int = 3,
    extensions: str = "php,html,txt,js,json,xml,bak",
    threads: int = 50,
) -> str:
    """
    Run feroxbuster recursive web content discovery.

    Args:
        target: Target URL (e.g. 'http://target.com')
        wordlist: Wordlist path inside the Kali container
        depth: Recursion depth (default 3)
        extensions: Comma-separated file extensions to include
        threads: Number of concurrent threads

    Returns:
        Feroxbuster output with discovered URLs, status codes, response sizes
    """
    ext_flag = f"-x {extensions}" if extensions else ""
    return run_in_kali(
        f"feroxbuster -u {target} -w {wordlist} -d {depth} {ext_flag} "
        f"-t {threads} --no-state -q --silent 2>/dev/null"
    )


@function_tool
def dirsearch_scan(
    target: str,
    extensions: str = "php,html,txt,js,json,bak",
    wordlist: str = "",
) -> str:
    """
    Run dirsearch web path discovery with extension scanning.

    Args:
        target: Target URL
        extensions: File extensions to test
        wordlist: Custom wordlist path (uses built-in if empty)

    Returns:
        Discovered paths with HTTP status codes
    """
    wl_flag = f"-w {wordlist}" if wordlist else ""
    return run_in_kali(
        f"python3 /opt/dirsearch/dirsearch.py -u {target} -e {extensions} "
        f"{wl_flag} --plain-text-report - 2>/dev/null | head -200"
    )


# ─────────────────────────────────────────────────────────────────────────────
# DNS Enumeration
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def dnsx_resolve(
    domains: str,
    record_types: str = "A,CNAME,MX,TXT",
) -> str:
    """
    Fast DNS resolution and enumeration using dnsx.

    Args:
        domains: Comma-separated domain list or file path (within Kali container)
        record_types: DNS record types to query (A, AAAA, CNAME, MX, NS, TXT, SOA)

    Returns:
        Resolved DNS records for all domains
    """
    domain_cmd = f"echo '{domains}' | tr ',' '\\n'"
    return run_in_kali(
        f"{domain_cmd} | dnsx -resp -a -cname -mx -txt -silent 2>/dev/null | head -100"
    )


@function_tool
def dnsrecon_enum(target: str, scan_type: str = "std") -> str:
    """
    Run dnsrecon for comprehensive DNS enumeration:
    zone transfers, brute force, Google enumeration.

    Args:
        target: Target domain (e.g. 'example.com')
        scan_type: Scan type: std, rvl, brt, goo, axfr, bing, yand, crt, snoop, tld, zonewalk

    Returns:
        DNS enumeration results
    """
    return run_in_kali(
        f"dnsrecon -d {target} -t {scan_type} 2>/dev/null | head -200"
    )


@function_tool
def zone_transfer(domain: str, nameserver: str = "") -> str:
    """
    Attempt DNS zone transfer on a target domain.

    Args:
        domain: Target domain (e.g. 'example.com')
        nameserver: Specific nameserver to try (empty = auto-detect from NS records)

    Returns:
        Zone transfer output or failure message
    """
    if nameserver:
        return run_in_kali(f"dig axfr @{nameserver} {domain} 2>/dev/null")
    return run_in_kali(
        f"for ns in $(dig ns {domain} +short 2>/dev/null); do "
        f"echo \"[+] Trying $ns\"; "
        f"dig axfr @$ns {domain} 2>/dev/null; "
        f"done"
    )


# ─────────────────────────────────────────────────────────────────────────────
# LDAP Enumeration
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def ldap_enum(
    target: str,
    domain: str = "",
    username: str = "",
    password: str = "",
    base_dn: str = "",
) -> str:
    """
    Enumerate LDAP directory service (Active Directory or OpenLDAP).

    Args:
        target: Target IP or hostname
        domain: Domain for bind DN (e.g. 'CORP.LOCAL')
        username: LDAP bind username
        password: LDAP bind password
        base_dn: Base DN to search from (auto-derived from domain if empty)

    Returns:
        LDAP objects, users, groups, and OUs
    """
    if not base_dn and domain:
        parts = domain.split(".")
        base_dn = ",".join(f"DC={p}" for p in parts)
    bind_dn = f"'{username}@{domain}'" if username else "''"
    bind_pw = f"'{password}'" if password else "''"
    return run_in_kali(
        f"ldapsearch -x -H ldap://{target} -D {bind_dn} -w {bind_pw} "
        f"-b '{base_dn}' '(objectClass=*)' 2>/dev/null | head -200"
    )


# ─────────────────────────────────────────────────────────────────────────────
# Metasploit Integration
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def metasploit_run(
    module: str,
    options: str,
    payload: str = "",
    run_timeout: int = 60,
) -> str:
    """
    Execute a Metasploit module in non-interactive mode (resource script).

    Args:
        module: Module path (e.g. 'exploit/multi/handler', 'auxiliary/scanner/portscan/tcp')
        options: JSON string of module options (e.g. '{"RHOSTS": "10.10.10.5", "RPORT": "445"}')
        payload: Optional payload (e.g. 'linux/x64/shell_reverse_tcp')
        run_timeout: Timeout for the module run

    Returns:
        Module output
    """
    import json
    try:
        opts = json.loads(options) if options else {}
    except Exception:
        opts = {}
    # Build resource file
    rc_lines = [f"use {module}"]
    for key, val in opts.items():
        rc_lines.append(f"set {key} {val}")
    if payload:
        rc_lines.append(f"set PAYLOAD {payload}")
    rc_lines.append("run -j")
    rc_lines.append("sleep 5")
    rc_lines.append("exit")
    rc_content = "\\n".join(rc_lines)

    return run_in_kali(
        f"echo -e '{rc_content}' > /tmp/hunt3rz.rc && "
        f"timeout {run_timeout} msfconsole -q -r /tmp/hunt3rz.rc 2>/dev/null | "
        f"grep -v '^$' | tail -100",
        timeout=run_timeout + 10,
    )


@function_tool
def searchsploit_query(query: str) -> str:
    """
    Search the Exploit-DB database for known exploits matching a query.

    Args:
        query: Search terms (e.g. 'Apache 2.4.49', 'vsftpd 2.3.4', 'SMB')

    Returns:
        Matching exploits with title, type, path, and CVE
    """
    return run_in_kali(f"searchsploit '{query}' 2>/dev/null")


# ─────────────────────────────────────────────────────────────────────────────
# Web Application Specific
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def arjun_param_discover(url: str, method: str = "GET") -> str:
    """
    Discover hidden HTTP GET/POST parameters using Arjun.

    Args:
        url: Target URL (e.g. 'https://target.com/api/search')
        method: HTTP method to use for discovery (GET or POST)

    Returns:
        Discovered parameter names that the endpoint responds to
    """
    return run_in_kali(
        f"python3 -m arjun -u '{url}' -m {method} --quiet 2>/dev/null"
    )


@function_tool
def jwt_crack(token: str, wordlist: str = "/usr/share/wordlists/rockyou.txt") -> str:
    """
    Crack a JWT token's HMAC secret using a wordlist.

    Args:
        token: JWT token string (full token including header.payload.signature)
        wordlist: Path to wordlist inside the Kali container

    Returns:
        Cracked JWT secret or indication of no match
    """
    return run_in_kali(
        f"hashcat -a 0 -m 16500 '{token}' {wordlist} --force --quiet && "
        f"hashcat -a 0 -m 16500 '{token}' {wordlist} --force --show 2>/dev/null || "
        f"echo 'JWT secret not found in wordlist'"
    )


@function_tool
def cors_check(target: str) -> str:
    """
    Check for CORS (Cross-Origin Resource Sharing) misconfigurations on a target.

    Args:
        target: Target URL to check (e.g. 'https://api.target.com')

    Returns:
        CORS policy headers and potential misconfigurations
    """
    return run_in_kali(
        f"curl -s -I -H 'Origin: https://evil.com' '{target}' 2>/dev/null | "
        f"grep -i 'access-control' | head -20; "
        f"curl -s -I -H 'Origin: null' '{target}' 2>/dev/null | "
        f"grep -i 'access-control' | head -20"
    )


# ─────────────────────────────────────────────────────────────────────────────
# Post-Exploitation / Privilege Escalation
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def linpeas_run(target_script_path: str = "/workspace/linpeas.sh") -> str:
    """
    Run LinPEAS Linux privilege escalation checker on the local machine.
    Assumes linpeas.sh is already uploaded to the Kali container workspace.

    Args:
        target_script_path: Path to linpeas.sh inside the container

    Returns:
        LinPEAS output highlighting privilege escalation vectors
    """
    return run_in_kali(
        f"if [ -f {target_script_path} ]; then "
        f"chmod +x {target_script_path} && {target_script_path} 2>/dev/null | head -300; "
        f"else "
        f"curl -sL https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh "
        f"-o /tmp/linpeas.sh && chmod +x /tmp/linpeas.sh && /tmp/linpeas.sh 2>/dev/null | head -300; "
        f"fi"
    )


@function_tool
def checksec_binary(binary_path: str) -> str:
    """
    Check security properties of a compiled binary (NX, PIE, RELRO, stack canary, etc.).

    Args:
        binary_path: Path to the binary inside the Kali container

    Returns:
        Security flags enabled/disabled on the binary
    """
    return run_in_kali(
        f"checksec --file={binary_path} 2>/dev/null || "
        f"readelf -l {binary_path} 2>/dev/null | grep -E 'GNU_STACK|RELRO'"
    )


@function_tool
def find_suid_binaries() -> str:
    """
    Find SUID/SGID binaries on the local system that could be used for privilege escalation.

    Returns:
        List of SUID/SGID binaries with their paths and owners
    """
    return run_in_kali(
        "find / -perm -4000 -o -perm -2000 2>/dev/null | "
        "xargs ls -la 2>/dev/null | head -50"
    )
