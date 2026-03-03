"""
hunt3rz/tools/kali_tools.py
────────────────────────────
CAI function tools wrapping core Kali Linux security tools.
All tools execute inside the Docker container via docker_runner.run_in_kali().

These tools are designed to be passed directly to CAI Agent(..., tools=[...]).
CAI auto-generates the JSON schema from type annotations and docstrings.
"""

from cai.sdk.agents import function_tool
from hunt3rz.tools.docker_runner import run_in_kali


# ─────────────────────────────────────────────────────────────────────────────
# Network Reconnaissance
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def nmap_scan(target: str, flags: str = "-sV -sC --open -T4") -> str:
    """
    Run an nmap network scan against a target host or IP range.

    Args:
        target: Target host, IP, or CIDR range (e.g. '10.10.10.5' or '192.168.1.0/24')
        flags: Nmap flags string (default: service+script detection, open ports, fast timing)

    Returns:
        Full nmap scan output
    """
    return run_in_kali(f"nmap {flags} {target}")


@function_tool
def nmap_full_port_scan(target: str) -> str:
    """
    Run a full-port TCP scan followed by service/version detection on found ports.

    Args:
        target: Target host or IP address

    Returns:
        Full nmap output with all open ports and service details
    """
    return run_in_kali(
        f"nmap -p- --min-rate 5000 -T4 {target} | grep open | awk -F/ '{{print $1}}' | tr '\\n' ',' | sed 's/,$//' | "
        f"xargs -I PORTS nmap -sV -sC -p PORTS {target}"
    )


@function_tool
def masscan_scan(target: str, ports: str = "1-65535", rate: int = 10000) -> str:
    """
    Run a masscan fast port scan against a target.

    Args:
        target: Target host or IP/CIDR
        ports: Port range (e.g. '1-1024' or '80,443,8080')
        rate: Packets per second rate (be careful on production networks)

    Returns:
        Masscan output listing open ports
    """
    return run_in_kali(f"masscan {target} -p{ports} --rate={rate}")


# ─────────────────────────────────────────────────────────────────────────────
# Web Enumeration
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def gobuster_dir(
    target: str,
    wordlist: str = "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    extensions: str = "php,html,txt,js,json",
    threads: int = 50,
) -> str:
    """
    Run gobuster directory/file brute-force against a web target.

    Args:
        target: Target URL (e.g. 'http://10.10.10.5')
        wordlist: Path to wordlist inside the Kali container
        extensions: Comma-separated file extensions to search for
        threads: Number of concurrent threads

    Returns:
        Gobuster output with found paths and status codes
    """
    return run_in_kali(
        f"gobuster dir -u {target} -w {wordlist} -x {extensions} -t {threads} --no-error -q"
    )


@function_tool
def gobuster_dns(target: str, wordlist: str = "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt") -> str:
    """
    Run gobuster DNS subdomain brute-force.

    Args:
        target: Target domain (e.g. 'example.com')
        wordlist: Wordlist path inside the container

    Returns:
        Gobuster DNS output with found subdomains
    """
    return run_in_kali(f"gobuster dns -d {target} -w {wordlist} -t 50 -q")


@function_tool
def ffuf_fuzz(url: str, wordlist: str, method: str = "GET", extra_flags: str = "") -> str:
    """
    Run ffuf web fuzzer to fuzz URL paths, parameters, or headers.

    Args:
        url: Target URL with FUZZ keyword placeholder (e.g. 'http://target.com/FUZZ')
        wordlist: Path to wordlist inside the container
        method: HTTP method (GET, POST, etc.)
        extra_flags: Additional ffuf flags (e.g. '-mc 200,301 -H "Cookie: sess=abc"')

    Returns:
        ffuf output with found matches
    """
    return run_in_kali(
        f"ffuf -u {url} -w {wordlist} -X {method} -mc 200,201,301,302,403 -c -v {extra_flags}"
    )


@function_tool
def nikto_scan(target: str, extra_flags: str = "") -> str:
    """
    Run nikto web server vulnerability scanner against a target.

    Args:
        target: Target URL or host (e.g. 'http://10.10.10.5')
        extra_flags: Additional nikto flags

@function_tool
    Returns:
        Nikto vulnerability scan output
    """
    return run_in_kali(f"nikto -h {target} {extra_flags} -nointeractive")


# ─────────────────────────────────────────────────────────────────────────────
# Exploitation
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def sqlmap_scan(
    url: str,
    params: str = "",
    level: int = 3,
    risk: int = 2,
    extra_flags: str = "--batch --random-agent",
) -> str:
    """
    Run sqlmap SQL injection scanner against a target URL.

    Args:
        url: Target URL (e.g. 'http://target.com/page.php?id=1')
        params: Optional POST data or parameter override (e.g. 'username=admin&pass=test')
        level: Detection level 1-5 (3 recommended for CTF)
        risk: Risk level 1-3 (2 recommended)
        extra_flags: Additional sqlmap flags

    Returns:
        sqlmap scan output with injection points found
    """
    data_flag = f"--data='{params}'" if params else ""
    return run_in_kali(
        f"sqlmap -u '{url}' {data_flag} --level={level} --risk={risk} {extra_flags}"
    )


@function_tool
def hydra_brute(
    target: str,
    service: str,
    username: str = "",
    password_list: str = "/usr/share/wordlists/rockyou.txt",
    username_list: str = "",
) -> str:
    """
    Run hydra password brute-force attack against a target service.

    Args:
        target: Target host or IP
        service: Service to attack (ssh, ftp, http-get, http-post-form, smb, etc.)
        username: Single username to test (mutually exclusive with username_list)
        password_list: Path to password wordlist inside the container
        username_list: Path to username wordlist (optional)

    Returns:
        Hydra output with found valid credentials
    """
    user_flag = f"-l {username}" if username else f"-L {username_list}"
    return run_in_kali(
        f"hydra {user_flag} -P {password_list} {target} {service} -t 4 -V 2>&1 | head -100"
    )


# ─────────────────────────────────────────────────────────────────────────────
# Password & Hash Cracking
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def hashcat_crack(
    hash_value: str,
    hash_mode: int,
    wordlist: str = "/usr/share/wordlists/rockyou.txt",
    rules: str = "",
) -> str:
    """
    Crack a password hash using hashcat.

    Args:
        hash_value: The hash string to crack (e.g. '5f4dcc3b5aa765d61d8327deb882cf99')
        hash_mode: Hashcat mode number (e.g. 0=MD5, 100=SHA1, 1000=NTLM, 1800=sha512crypt)
        wordlist: Path to wordlist inside the container
        rules: Optional rules file (e.g. '/usr/share/hashcat/rules/best64.rule')

    Returns:
        Hashcat cracking result
    """
    rules_flag = f"-r {rules}" if rules else ""
    return run_in_kali(
        f"echo '{hash_value}' > /tmp/hash.txt && "
        f"hashcat -m {hash_mode} /tmp/hash.txt {wordlist} {rules_flag} --force --quiet && "
        f"hashcat -m {hash_mode} /tmp/hash.txt --show"
    )


@function_tool
def john_crack(hash_file_content: str, wordlist: str = "/usr/share/wordlists/rockyou.txt", format: str = "") -> str:
    """
    Crack password hashes using John the Ripper.

    Args:
        hash_file_content: Content of the hash file (will be written to /tmp/john_hashes.txt)
        wordlist: Path to wordlist file inside the container
        format: Hash format hint (e.g. 'raw-md5', 'bcrypt', 'sha512crypt')

    Returns:
        John cracking output with cracked passwords
    """
    format_flag = f"--format={format}" if format else ""
    return run_in_kali(
        f"echo '{hash_file_content}' > /tmp/john_hashes.txt && "
        f"john /tmp/john_hashes.txt --wordlist={wordlist} {format_flag} && "
        f"john /tmp/john_hashes.txt --show"
    )


# ─────────────────────────────────────────────────────────────────────────────
# Packet Analysis
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def tcpdump_capture(interface: str = "eth0", filter: str = "", duration: int = 10, output_file: str = "/workspace/capture.pcap") -> str:
    """
    Capture network traffic using tcpdump.

    Args:
        interface: Network interface to capture on (e.g. 'eth0', 'tun0')
        filter: BPF filter expression (e.g. 'port 80', 'host 10.10.10.5')
        duration: Capture duration in seconds
        output_file: Where to save the pcap file

    Returns:
        Capture summary and output file path
    """
    filter_flag = f"'{filter}'" if filter else ""
    return run_in_kali(
        f"timeout {duration} tcpdump -i {interface} {filter_flag} -w {output_file} -q && "
        f"echo 'Capture saved to {output_file}' && "
        f"tcpdump -r {output_file} -n | head -50"
    )


@function_tool
def tshark_analyze(
    pcap_file: str = "/workspace/capture.pcap",
    display_filter: str = "",
    fields: str = "",
) -> str:
    """
    Analyze a pcap file with tshark (Wireshark CLI).

    Args:
        pcap_file: Path to pcap file inside the container
        display_filter: Wireshark display filter (e.g. 'http', 'ftp', 'tcp.stream == 0')
        fields: Fields to extract (e.g. 'http.request.uri http.authorization')

    Returns:
        tshark analysis output
    """
    filter_flag = f"-Y '{display_filter}'" if display_filter else ""
    fields_flag = " ".join(f"-e {f}" for f in fields.split()) if fields else ""
    fields_cmd = f"-T fields {fields_flag}" if fields else ""
    return run_in_kali(
        f"tshark -r {pcap_file} {filter_flag} {fields_cmd} 2>/dev/null | head -200"
    )


# ─────────────────────────────────────────────────────────────────────────────
# Generic Shell
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def run_shell_command(command: str) -> str:
    """
    Run any arbitrary Linux shell command inside the Kali container.
    Use this for custom commands, piped commands, file operations, etc.

    Args:
        command: Full shell command to run (supports pipes, redirects, etc.)

    Returns:
        Command output (stdout and stderr combined)
    """
    return run_in_kali(command)
