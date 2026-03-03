"""
hunt3rz/main.py
─────────────────
Hunt3rz CLI entry point — now with memory, thinking, and graph support.
"""

import asyncio
import os
import sys
from typing import Optional

try:
    import litellm
    litellm.telemetry = False
    litellm.drop_params = True
except ImportError:
    pass

import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import print as rprint

from hunt3rz.config import settings
from hunt3rz.tools.docker_runner import get_kali_status

app = typer.Typer(
    name="hunt3rz",
    help="🎯 Hunt3rz — Dynamic AI Cybersecurity Agent (CTF | Red Team | Blue Team | Bug Bounty)",
    rich_markup_mode="rich",
    no_args_is_help=True,
)
console = Console()

BANNER = """
[bold red]
  ██╗  ██╗██╗   ██╗███╗   ██╗████████╗██████╗ ██████╗ ███████╗
  ██║  ██║██║   ██║████╗  ██║╚══██╔══╝╚════██╗██╔══██╗╚══███╔╝
  ███████║██║   ██║██╔██╗ ██║   ██║    █████╔╝██████╔╝  ███╔╝ 
  ██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔═══╝ ██╔══██╗ ███╔╝  
  ██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║███████╗
  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝╚══════╝
[/bold red]
[dim]  Dynamic AI Cybersecurity Agent | Powered by CAI Framework[/dim]
"""


@app.command("run")
def run(
    task: str = typer.Argument(..., help="Task description or challenge question"),
    mode: str = typer.Option("triage", "--mode", "-m",
                             help="Agent mode: triage|ctf|redteam|blueteam|bughunter|network|osint|crypto"),
    target: Optional[str] = typer.Option(None, "--target", "-t",
                                         help="Target host/IP/URL/domain"),
    max_turns: int = typer.Option(settings.max_turns, "--max-turns",
                                  help="Max agent reasoning turns"),
    model: Optional[str] = typer.Option(None, "--model",
                                        help="Override model (e.g. gpt-4o, claude-3-5-sonnet-20241022)"),
    # ── Memory flags ─────────────────────────────────────────────────────────
    session_id: Optional[str] = typer.Option(None, "--session", "-s",
                                              help="Resume a previous session by ID"),
    no_memory: bool = typer.Option(False, "--no-memory",
                                   help="Disable session memory for this run"),
    # ── Thinking flags ────────────────────────────────────────────────────────
    thinking: bool = typer.Option(True, "--thinking/--no-thinking",
                                  help="Enable extended thinking / reasoning display"),
    thinking_budget: int = typer.Option(8000, "--thinking-budget",
                                        help="Token budget for extended thinking"),
    # ── Graph flags ───────────────────────────────────────────────────────────
    show_graph: bool = typer.Option(True, "--graph/--no-graph",
                                    help="Show process graph after completion"),
    save_graph: Optional[str] = typer.Option(None, "--save-graph",
                                             help="Save Mermaid graph to this .md file path"),
    # ── Parallel flags ─────────────────────────────────────────────────────────
    parallel: Optional[str] = typer.Option(None, "--parallel", "-P",
                                           help="Parallel modes (comma-separated, e.g. osint,network,bughunter)"),
    # ── Deep research flags ────────────────────────────────────────────────────
    deep: bool = typer.Option(False, "--deep",
                              help="Multi-phase iterative pentest (5 phases)"),
    deep_phases: int = typer.Option(5, "--deep-phases",
                                   help="Number of research phases (1-5)"),
    # ── Loop thinking flags ────────────────────────────────────────────────────
    loop: bool = typer.Option(False, "--loop",
                              help="Loop thinking mode (think → act → reflect cycles)"),
    loop_turns: int = typer.Option(10, "--loop-turns",
                                   help="Max loop iterations"),
    # ── Debug flags ────────────────────────────────────────────────────────────
    verbose: bool = typer.Option(False, "--verbose", "-v",
                                 help="Enable verbose debug logging (displays internal SDK/HTTP logs)"),
):
    """🎯 Run a cybersecurity task with the specified agent mode.

    Supports persistent memory (SQLite), extended thinking display,
    and start-to-end process graph rendering.
    """
    from hunt3rz.agents.triage import get_agent
    from hunt3rz.memory.database import memory
    from hunt3rz.thinking import ThinkingConfig, run_with_thinking
    from hunt3rz.graph.tracker import ProcessGraph

    if verbose:
        import logging
        logging.basicConfig(
            level=logging.DEBUG,
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%H:%M:%S"
        )
        console.print("[dim yellow]Verbose debug logging enabled.[/dim yellow]")

    console.print(BANNER)

    # Config warnings
    for issue in settings.validate():
        console.print(f"[yellow]⚠ {issue}[/yellow]")

    # Build task
    full_task = task
    if target:
        full_task = f"Target: {target}\n\nTask: {task}"

    # ── Memory: create or resume session ─────────────────────────────────────
    mem_session_id: Optional[str] = None
    memory_context = ""
    if not no_memory:
        if session_id:
            # Resume existing session
            existing = memory.get_session(session_id)
            if existing:
                mem_session_id = session_id
                console.print(f"[cyan]📂 Resuming session:[/cyan] {session_id[:8]}...")
                memory_context = memory.get_session_context(session_id)
            else:
                console.print(f"[yellow]Session {session_id[:8]} not found — creating new[/yellow]")
        if not mem_session_id:
            mem_session_id = memory.create_session(
                mode=mode,
                target=target,
                task=task,
                model=model or settings.primary_model,
            )
            console.print(f"[cyan]🗄  New session:[/cyan] {mem_session_id[:8]}")
        # Export session_id so memory tools can pick it up
        os.environ["HUNT3RZ_SESSION_ID"] = mem_session_id

    # ── Graph: initialise graph tracker ──────────────────────────────────────
    graph = ProcessGraph(
        session_id=mem_session_id or "",
        mode=mode,
        target=target or "",
    )

    # ── Thinking config ───────────────────────────────────────────────────────
    think_cfg = ThinkingConfig(
        enabled=thinking,
        budget_tokens=thinking_budget,
        show_thinking=thinking,
    )

    # ── Agent selection ───────────────────────────────────────────────────────
    agent = get_agent(mode)
    agent_node = graph.agent_start(agent.name)

    console.print(f"[bold cyan]Mode:[/bold cyan] {mode.upper()} → [bold]{agent.name}[/bold]")
    console.print(f"[bold cyan]Model:[/bold cyan] {model or settings.primary_model}")
    console.print(f"[bold cyan]Kali:[/bold cyan] {get_kali_status()}")
    if target:
        console.print(f"[bold cyan]Target:[/bold cyan] {target}")
    if mem_session_id:
        console.print(f"[bold cyan]Memory:[/bold cyan] Session {mem_session_id[:8]}")
    if thinking:
        console.print(f"[bold cyan]Thinking:[/bold cyan] enabled ({thinking_budget} token budget)")
    console.print()

    # ── Prepend memory context to task if available ───────────────────────────
    if memory_context:
        full_task = f"{memory_context}\n\n---\n\n{full_task}"

    async def _run():
        try:
            from cai.sdk.agents.exceptions import (
                InputGuardrailTripwireTriggered,
                OutputGuardrailTripwireTriggered,
                MaxTurnsExceeded,
            )

            # ───────────────────────────────────────────────────────────────────────
            # PARALLEL mode
            # ───────────────────────────────────────────────────────────────────────
            if parallel:
                from hunt3rz.agents.parallel import run_parallel
                modes_list = [m.strip() for m in parallel.split(",") if m.strip()]
                par_result = await run_parallel(
                    modes=modes_list,
                    task=full_task,
                    target=target,
                    max_turns=max_turns,
                    memory_session_id=mem_session_id,
                    thinking_config=think_cfg,
                )
                graph.end(summary=f"Parallel: {len(par_result.successful_branches)}/{len(par_result.branches)} OK")
                par_result.render_summary()
                console.print(Panel(
                    par_result.combined_output()[:3000],
                    title="[bold green]✅ Parallel Result[/bold green]",
                    border_style="green",
                ))
                if mem_session_id:
                    memory.update_session_status(mem_session_id, "completed")
                    checkpoint_file = f"workspace/report_{mem_session_id[:8]}.md"
                    with open(checkpoint_file, "w", encoding="utf-8") as f:
                        f.write(f"# Hunt3rz Checkpoint Report\n\n**Session:** {mem_session_id}\n**Task:** {task}\n**Mode:** Parallel\n\n## Output\n\n{par_result.combined_output()}")
                    console.print(f"[bold green]💾 Checkpoint saved to {checkpoint_file}[/bold green]")
                if show_graph:
                    graph.render_tree()
                return

            # ───────────────────────────────────────────────────────────────────────
            # DEEP RESEARCH mode
            # ───────────────────────────────────────────────────────────────────────
            if deep or mode == "deep":
                from hunt3rz.agents.deep_research import DeepResearchRunner
                runner = DeepResearchRunner(
                    max_phases=max(1, min(deep_phases, 5)),
                    max_turns_per_phase=max_turns,
                    memory_session_id=mem_session_id,
                    agent_mode=mode if mode != "deep" else "bughunter",
                )
                deep_result = await runner.run(
                    task=task,
                    target=target,
                    thinking_config=think_cfg,
                )
                graph.end(summary=f"Deep research: {len(deep_result.phases)} phases")
                console.print(Panel(
                    deep_result.final_report[:3000],
                    title="[bold green]✅ Deep Research Report[/bold green]",
                    border_style="green",
                ))
                if mem_session_id:
                    memory.add_message(mem_session_id, "assistant", deep_result.final_report[:4000])
                    memory.update_session_status(mem_session_id, "completed")
                    checkpoint_file = f"workspace/report_{mem_session_id[:8]}.md"
                    with open(checkpoint_file, "w", encoding="utf-8") as f:
                        f.write(f"# Hunt3rz Checkpoint Report\n\n**Session:** {mem_session_id}\n**Task:** {task}\n**Mode:** Deep Research\n\n## Output\n\n{deep_result.final_report}")
                    console.print(f"[bold green]💾 Checkpoint saved to {checkpoint_file}[/bold green]")
                if show_graph:
                    graph.render_tree()
                return

            # ───────────────────────────────────────────────────────────────────────
            # LOOP THINKING mode
            # ───────────────────────────────────────────────────────────────────────
            if loop:
                from hunt3rz.thinking import ThinkingLoop
                thinking_loop = ThinkingLoop(
                    max_iterations=loop_turns,
                    memory_session_id=mem_session_id,
                )
                final_out, iterations = await thinking_loop.run(
                    agent=agent,
                    task=task,
                    target=target,
                    thinking_config=think_cfg,
                )
                graph.end(summary=f"Loop: {len(iterations)} iterations")
                console.print(Panel(
                    final_out[:3000],
                    title="[bold green]✅ Loop Result[/bold green]",
                    border_style="green",
                ))
                if mem_session_id:
                    memory.update_session_status(mem_session_id, "completed")
                    checkpoint_file = f"workspace/report_{mem_session_id[:8]}.md"
                    with open(checkpoint_file, "w", encoding="utf-8") as f:
                        f.write(f"# Hunt3rz Checkpoint Report\n\n**Session:** {mem_session_id}\n**Task:** {task}\n**Mode:** Loop\n\n## Output\n\n{final_out}")
                    console.print(f"[bold green]💾 Checkpoint saved to {checkpoint_file}[/bold green]")
                if show_graph:
                    graph.render_tree()
                return

            # STANDARD single-agent mode
            # ───────────────────────────────────────────────────────────────────────
            with console.status("[bold green]Agent thinking...[/bold green]\n", spinner="dots", speed=0.5):
                result, tracker = await run_with_thinking(
                    agent=agent,
                    input_text=full_task,
                    max_turns=max_turns,
                    thinking_config=think_cfg,
                    memory_session_id=mem_session_id,
                )

            graph.agent_end(agent_node, success=True)

            # Record thinking steps as graph nodes
            for step in tracker.steps:
                if step.tool_used:
                    tn = graph.tool_start(step.tool_used)
                    graph.tool_end(tn, step.content[:150])
                elif step.content:
                    graph.thinking_step(step.content[:60])

            graph.end(summary=f"Completed in {len(tracker.steps)} steps")

            # Save to memory and checkpoint
            if mem_session_id:
                memory.add_message(mem_session_id, "assistant", str(result.final_output))
                memory.update_session_status(mem_session_id, "completed")
                checkpoint_file = f"workspace/report_{mem_session_id[:8]}.md"
                with open(checkpoint_file, "w", encoding="utf-8") as f:
                    f.write(f"# Hunt3rz Checkpoint Report\n\n**Session:** {mem_session_id}\n**Task:** {task}\n**Mode:** {mode}\n\n## Output\n\n{result.final_output}")
                console.print(f"[bold green]💾 Checkpoint saved to {checkpoint_file}[/bold green]")

            # Final output
            console.print(
                Panel(
                    str(result.final_output),
                    title="[bold green]✅ Result[/bold green]",
                    border_style="green",
                )
            )

            if mem_session_id:
                stats = memory.get_summary_stats(mem_session_id)
                console.print(
                    f"[dim]Session {mem_session_id[:8]} — "
                    f"{stats['tool_calls']} tools / "
                    f"{sum(stats['findings_by_severity'].values())} findings[/dim]"
                )

            # Show process graph
            if show_graph:
                graph.render_tree()
                graph.render_stats()

            if save_graph:
                graph.save_mermaid(save_graph)

        except Exception as e:
            graph.agent_end(agent_node, success=False)
            graph.end(summary=f"Failed: {type(e).__name__}")
            if show_graph:
                graph.render_tree()
            # Import here to avoid circular issues at module load
            try:
                from cai.sdk.agents.exceptions import (
                    InputGuardrailTripwireTriggered,
                    OutputGuardrailTripwireTriggered,
                    MaxTurnsExceeded,
                )
                if isinstance(e, InputGuardrailTripwireTriggered):
                    console.print(f"[bold red]🚫 Scope Guardrail Triggered:[/bold red] {e}")
                elif isinstance(e, OutputGuardrailTripwireTriggered):
                    console.print(f"[bold red]🚫 Safety Guardrail Triggered:[/bold red] {e}")
                elif isinstance(e, MaxTurnsExceeded):
                    console.print(f"[bold yellow]⚠ Max turns ({max_turns}) exceeded.[/bold yellow]")
                else:
                    console.print(f"[bold red]❌ Error:[/bold red] {e}")
            except ImportError:
                console.print(f"[bold red]❌ Error:[/bold red] {e}")
            if mem_session_id:
                memory.update_session_status(mem_session_id, "failed")
            sys.exit(1)

    asyncio.run(_run())


@app.command("sessions")
def sessions(
    mode: Optional[str] = typer.Option(None, "--mode", "-m",
                                       help="Filter by agent mode"),
    limit: int = typer.Option(20, "--limit", "-n", help="Max sessions to show"),
):
    """📂 List past hunt3rz sessions stored in memory."""
    from hunt3rz.memory.database import memory

    console.print(BANNER)
    rows = memory.list_sessions(mode=mode, limit=limit)
    if not rows:
        console.print("[yellow]No sessions found.[/yellow]")
        return

    table = Table(title="Hunt3rz Sessions", border_style="cyan")
    table.add_column("ID", style="dim", max_width=12)
    table.add_column("Mode", style="bold yellow")
    table.add_column("Target")
    table.add_column("Status")
    table.add_column("Model")
    table.add_column("Date")

    for r in rows:
        sid = r["id"][:8] + "..."
        status_color = {"active": "cyan", "completed": "green", "failed": "red"}.get(
            r["status"], "white"
        )
        table.add_row(
            sid,
            r["mode"],
            r.get("target") or "—",
            f"[{status_color}]{r['status']}[/{status_color}]",
            r.get("model") or "—",
            r["created_at"][:16],
        )
    console.print(table)


@app.command("findings")
def findings_cmd(
    session: str = typer.Argument(..., help="Session ID to retrieve findings for"),
    severity: Optional[str] = typer.Option(None, "--severity", "-s",
                                           help="Filter: CRITICAL|HIGH|MEDIUM|LOW|INFO|FLAG"),
):
    """🎯 Show security findings from a session."""
    from hunt3rz.memory.database import memory

    console.print(BANNER)
    rows = memory.get_findings(session, severity=severity)
    if not rows:
        console.print(f"[yellow]No findings for session {session[:8]}[/yellow]")
        return

    table = Table(title=f"Findings — Session {session[:8]}", border_style="red")
    table.add_column("Severity", style="bold")
    table.add_column("Title")
    table.add_column("Target")
    table.add_column("Tags")

    colors = {"CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow",
              "LOW": "green", "INFO": "white", "FLAG": "magenta"}
    for f in rows:
        c = colors.get(f["severity"], "white")
        table.add_row(
            f"[{c}]{f['severity']}[/{c}]",
            f["title"][:60],
            f.get("target") or "—",
            ", ".join(f.get("tags") or [])[:40],
        )
    console.print(table)


@app.command("list-agents")
def list_agents():
    """📋 List all available agent modes."""
    from hunt3rz.agents.triage import AGENT_REGISTRY

    console.print(BANNER)
    table = Table(title="Available Hunt3rz Agent Modes", border_style="cyan")
    table.add_column("Mode", style="bold yellow")
    table.add_column("Agent Name", style="bold")
    table.add_column("Description")

    descriptions = {
        "triage":    "Auto-detect mode and route to best specialist",
        "ctf":       "CTF challenge solver (Web, Pwn, Crypto, Forensics, Rev)",
        "redteam":   "Full kill-chain penetration testing (MITRE ATT&CK)",
        "blueteam":  "Threat detection, log analysis, incident response",
        "bughunter": "OWASP web app testing and professional bug reports",
        "network":   "Port scanning, traffic capture, protocol analysis",
        "osint":     "Subdomain enum, WHOIS, Shodan, theHarvester",
        "crypto":    "Hash cracking, cipher decoding, encoding detection",
    }

    seen = set()
    for mode, agent in AGENT_REGISTRY.items():
        if agent.name not in seen:
            seen.add(agent.name)
            table.add_row(mode, agent.name, descriptions.get(mode, ""))
    console.print(table)


@app.command("list-tools")
def list_tools():
    """🔧 List all available Kali Linux tools."""
    console.print(BANNER)
    console.print(f"\n{get_kali_status()}\n")

    table = Table(title="Kali Tool Registry", border_style="red")
    table.add_column("Tool", style="bold yellow")
    table.add_column("Category")
    table.add_column("Purpose")

    tools = [
        ("nmap", "Recon", "Network port & service scanning"),
        ("masscan", "Recon", "Ultra-fast port scanning"),
        ("gobuster", "Web Enum", "Directory/DNS brute-force"),
        ("ffuf", "Web Enum", "Web fuzzing (FUZZ keyword)"),
        ("feroxbuster", "Web Enum", "Recursive web content discovery"),
        ("dirsearch", "Web Enum", "Directory search with extensions"),
        ("nikto", "Web Scan", "Web server vulnerability scan"),
        ("sqlmap", "Exploitation", "SQL injection testing"),
        ("xsstrike", "Exploitation", "XSS vulnerability detection"),
        ("wpscan", "CMS", "WordPress vulnerability scanner"),
        ("hydra", "Auth", "Login brute-force"),
        ("hashcat", "Passwords", "GPU hash cracking"),
        ("john", "Passwords", "John the Ripper"),
        ("jwt_crack", "Auth", "JWT secret cracking (hashcat 16500)"),
        ("enum4linux", "SMB/AD", "SMB/Windows enumeration"),
        ("smbmap", "SMB/AD", "SMB share permissions"),
        ("ldap_enum", "SMB/AD", "LDAP directory enumeration"),
        ("sslscan", "TLS", "SSL/TLS cipher analysis"),
        ("testssl", "TLS", "Comprehensive TLS vulnerability scan"),
        ("subfinder", "OSINT", "Passive subdomain enumeration"),
        ("httpx", "OSINT", "HTTP probing & fingerprinting"),
        ("nuclei", "Scanning", "Template-based vuln scanner"),
        ("amass", "OSINT", "Subdomain + ASN enumeration"),
        ("theHarvester", "OSINT", "Email and OSINT gathering"),
        ("dnsx", "DNS", "Fast multi-DNS resolution"),
        ("dnsrecon", "DNS", "DNS zone transfer & records"),
        ("arjun", "Web", "Hidden HTTP parameter discovery"),
        ("searchsploit", "Exploit-DB", "Local CVE/exploit search"),
        ("metasploit_run", "Exploitation", "Metasploit module runner"),
        ("cors_check", "Web", "CORS misconfiguration check"),
        ("linpeas", "PrivEsc", "Linux privilege escalation checks"),
        ("checksec", "Binary", "Binary security flag analysis"),
        ("tcpdump", "Network", "Packet capture"),
        ("tshark", "Network", "Packet analysis"),
    ]

    for tool, cat, purpose in tools:
        table.add_row(tool, cat, purpose)
    console.print(table)


@app.command("status")
def status():
    """📊 Show Hunt3rz configuration and system status."""
    from hunt3rz.memory.database import memory

    console.print(BANNER)
    table = Table(title="Hunt3rz Status", border_style="blue")
    table.add_column("Setting", style="bold")
    table.add_column("Value")

    table.add_row("Primary Model", settings.primary_model)
    table.add_row("Fallback Model", settings.fallback_model)
    table.add_row("Anthropic API Key",
                  "✅ Set" if settings.anthropic_api_key else "❌ Not set")
    table.add_row("OpenAI API Key",
                  "✅ Set" if settings.openai_api_key else "❌ Not set")
    table.add_row("Kali Container", settings.kali_container)
    table.add_row("Kali Status", get_kali_status())
    table.add_row("Max Turns", str(settings.max_turns))
    table.add_row("Target Scope",
                  ", ".join(settings.target_scope) if settings.scope_enabled else "⚠ DISABLED")

    # Memory DB stats
    try:
        all_sessions = memory.list_sessions(limit=1000)
        table.add_row("Memory DB", str(memory.db_path))
        table.add_row("Total Sessions", str(len(all_sessions)))
    except Exception:
        table.add_row("Memory DB", "⚠ Not initialized")

    console.print(table)

    for issue in settings.validate():
        console.print(f"[yellow]⚠ {issue}[/yellow]")


@app.command("api")
def api():
    """🌐 Start Hunt3rz HTTP API server (via cai --api)."""
    import subprocess
    console.print("[bold green]Starting CAI API Server...[/bold green]")
    console.print("Endpoint: http://localhost:8000/api/v1/health")
    subprocess.run(["cai", "--api"])


if __name__ == "__main__":
    app()
