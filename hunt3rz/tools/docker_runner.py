"""
hunt3rz/tools/docker_runner.py
───────────────────────────────
Core engine for executing commands inside the Kali Linux Docker container.
All hunt3rz Kali tool wrappers use this module for actual execution.
"""

import re
import subprocess
from typing import Optional

from hunt3rz.config import settings

# ── Dangerous command patterns (block before execution) ──────────────────────
_BLOCKED_PATTERNS: list[re.Pattern] = [
    re.compile(r"rm\s+-[rf]+\s+/"),          # rm -rf /
    re.compile(r"mkfs"),                       # Format filesystems
    re.compile(r"dd\s+if=.*of=/dev/(sd|hd|vd|nvme)"),  # Wipe disk
    re.compile(r"shutdown|reboot|poweroff|halt"),
    re.compile(r":()\{.*\};:"),               # Fork bomb
    re.compile(r">\s*/dev/sda"),              # Overwrite disk
]


def _is_dangerous(command: str) -> tuple[bool, str]:
    """Check if a command matches a blocked pattern."""
    for pattern in _BLOCKED_PATTERNS:
        if pattern.search(command):
            return True, f"Blocked pattern detected: {pattern.pattern}"
    return False, ""


def run_in_kali(
    command: str,
    timeout: Optional[int] = None,
    workdir: str = "/workspace",
) -> str:
    """
    Execute a shell command inside the Kali Linux Docker container.

    Args:
        command: The shell command string to run (passed to /bin/bash -c)
        timeout: Execution timeout in seconds. Defaults to settings.kali_timeout
        workdir: Working directory inside the container

    Returns:
        Command stdout + stderr as a single string

    Raises:
        RuntimeError: If the command is blocked or Docker exec fails
    """
    timeout = timeout or settings.kali_timeout
    container = settings.kali_container

    # Safety check
    blocked, reason = _is_dangerous(command)
    if blocked:
        return f"[BLOCKED] {reason}\nCommand: {command}"

    docker_cmd = [
        "docker", "exec",
        "--workdir", workdir,
        container,
        "/bin/bash", "-c", command,
    ]

    try:
        result = subprocess.run(
            docker_cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        output = result.stdout or ""
        if result.stderr:
            output += f"\n[stderr]\n{result.stderr}"
        if result.returncode != 0:
            output += f"\n[exit code: {result.returncode}]"
        return output.strip() or "(no output)"
    except subprocess.TimeoutExpired:
        return f"[TIMEOUT] Command exceeded {timeout}s limit: {command}"
    except FileNotFoundError:
        return "[ERROR] Docker is not installed or not found in PATH"
    except Exception as e:
        return f"[ERROR] Docker exec failed: {e}"


def run_in_kali_interactive(commands: list[str], timeout: Optional[int] = None) -> str:
    """
    Execute multiple commands sequentially in the same shell session.

    Args:
        commands: List of shell commands to run in sequence
        timeout: Total timeout for all commands

    Returns:
        Combined output from all commands
    """
    script = " && ".join(commands)
    return run_in_kali(script, timeout=timeout)


def check_kali_available() -> bool:
    """Check if the Kali container is running and reachable."""
    result = subprocess.run(
        ["docker", "inspect", "--format", "{{.State.Running}}", settings.kali_container],
        capture_output=True,
        text=True,
    )
    return result.returncode == 0 and result.stdout.strip() == "true"


def get_kali_status() -> str:
    """Return a human-readable status of the Kali container."""
    if check_kali_available():
        return f"✅ Kali container '{settings.kali_container}' is running"
    return f"❌ Kali container '{settings.kali_container}' is NOT running. Run: docker-compose up -d"
