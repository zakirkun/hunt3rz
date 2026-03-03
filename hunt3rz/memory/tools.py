from cai.sdk.agents import function_tool
"""
hunt3rz/memory/tools.py
─────────────────────────
CAI function tools that give agents direct access to the memory system.
These tools allow agents to save findings, query past sessions, and recall context.
"""

from hunt3rz.memory.database import memory


# ─────────────────────────────────────────────────────────────────────────────
# Finding Tools
# ─────────────────────────────────────────────────────────────────────────────

@function_tool
def save_finding(
    title: str,
    severity: str,
    description: str = "",
    evidence: str = "",
    target: str = "",
    tags: str = "",
    session_id: str = "",
) -> str:
    """
    Save a security finding or flag to persistent memory for this session.
    Use this whenever you discover a vulnerability, flag, credential, or notable intel.

    Args:
        title: Short finding title (e.g. 'SQL Injection on /login', 'Flag: CTF{abc123}')
        severity: Severity level: CRITICAL | HIGH | MEDIUM | LOW | INFO | FLAG
        description: Detailed description of the finding
        evidence: Raw output, PoC, or supporting evidence
        target: Affected target host/URL/endpoint
        tags: Comma-separated tags (e.g. 'sqli,authentication,owasp-a03')
        session_id: Current session ID (filled automatically when using IntelligentContext)

    Returns:
        Confirmation with finding ID
    """
    tag_list = [t.strip() for t in tags.split(",") if t.strip()] if tags else []
    fid = memory.add_finding(
        session_id=session_id or _current_session_id(),
        severity=severity.upper(),
        title=title,
        description=description,
        evidence=evidence[:3000] if evidence else None,
        target=target or None,
        tags=tag_list,
    )
    return f"✅ Finding saved (ID: {fid[:8]}): [{severity}] {title}"


@function_tool
def get_findings_summary(session_id: str = "") -> str:
    """
    Retrieve all findings from the current session memory.

    Args:
        session_id: Session ID to retrieve findings for (current session if empty)

    Returns:
        Formatted list of all findings with severity, title, and target
    """
    sid = session_id or _current_session_id()
    findings = memory.get_findings(sid)
    if not findings:
        return "No findings recorded for this session yet."

    lines = [f"## Findings ({len(findings)} total)\n"]
    for f in findings:
        lines.append(f"[{f['severity']}] **{f['title']}**")
        if f.get("target"):
            lines.append(f"  Target: {f['target']}")
        if f.get("description"):
            lines.append(f"  {f['description'][:200]}")
        lines.append("")
    return "\n".join(lines)


@function_tool
def search_memory(query: str) -> str:
    """
    Search all past findings in memory for relevant intel.
    Useful for checking if a target was already tested or a vuln was previously found.

    Args:
        query: Search term (e.g. 'SQLi', '192.168.1.5', 'admin password')

    Returns:
        Matching findings across all sessions
    """
    results = memory.search_findings(query, limit=10)
    if not results:
        return f"No past findings matching '{query}'"
    lines = [f"## Memory search: '{query}' ({len(results)} results)\n"]
    for r in results:
        lines.append(f"[{r['severity']}] {r['title']} — Session: {r['session_id'][:8]}")
        if r.get("description"):
            lines.append(f"  {r['description'][:150]}")
    return "\n".join(lines)


@function_tool
def save_target(
    host: str,
    ip: str = "",
    open_ports: str = "",
    os: str = "",
    notes: str = "",
    session_id: str = "",
) -> str:
    """
    Save or update a discovered target in memory.

    Args:
        host: Hostname or IP of the target
        ip: Resolved IP address (if different from host)
        open_ports: Comma-separated list of open port numbers (e.g. '22,80,443,8080')
        os: Detected operating system
        notes: Free-form notes about the target
        session_id: Current session ID

    Returns:
        Confirmation message
    """
    port_list = [int(p.strip()) for p in open_ports.split(",") if p.strip().isdigit()] if open_ports else []
    tid = memory.upsert_target(
        session_id=session_id or _current_session_id(),
        host=host,
        ip=ip or None,
        open_ports=port_list if port_list else None,
        os=os or None,
        notes=notes or None,
        status="scanning",
    )
    return f"✅ Target saved: {host} | ports: {port_list} | ID: {tid[:8]}"


@function_tool
def get_session_context_summary(session_id: str = "") -> str:
    """
    Get a full memory context summary for the current session.
    Includes targets, findings, and tool history. Use this to recall past work.

    Args:
        session_id: Session ID (current session if empty)

    Returns:
        Full session context as human-readable text
    """
    sid = session_id or _current_session_id()
    return memory.get_session_context(sid) or "No session context available."


@function_tool
def _current_session_id() -> str:
    """Try to get the current session ID from context (fallback to 'unknown')."""
    # This is filled in by IntelligentContext when running; fallback gracefully
    import os
    return os.getenv("HUNT3RZ_SESSION_ID", "unknown")
