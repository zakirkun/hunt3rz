"""
hunt3rz/agents/parallel.py
──────────────────────────
Parallel Agent Runner — run multiple specialist agents simultaneously
using asyncio.gather and merge their findings into a unified result.

Usage:
    hunt3rz run "Full recon" --target dvwa.csalab.app \\
        --parallel osint,network,bughunter
"""

import asyncio
import time
from dataclasses import dataclass, field
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.columns import Columns
from rich.live import Live
from rich.progress import Progress, SpinnerColumn, TextColumn

console = Console()


# ─────────────────────────────────────────────────────────────────────────────
# Result types
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class AgentBranchResult:
    """Result from a single agent branch in a parallel run."""
    mode: str
    agent_name: str
    output: str
    success: bool
    error: Optional[str] = None
    duration_ms: int = 0
    tool_count: int = 0
    steps: list = field(default_factory=list)


@dataclass
class ParallelResult:
    """Aggregated result from a parallel multi-agent run."""
    branches: list[AgentBranchResult] = field(default_factory=list)
    total_duration_ms: int = 0
    task: str = ""
    target: str = ""

    @property
    def successful_branches(self) -> list[AgentBranchResult]:
        return [b for b in self.branches if b.success]

    @property
    def failed_branches(self) -> list[AgentBranchResult]:
        return [b for b in self.branches if not b.success]

    def combined_output(self) -> str:
        """Merge all branch outputs into a single report."""
        parts = []
        for b in self.successful_branches:
            parts.append(
                f"## {'✅' if b.success else '❌'} {b.mode.upper()} — {b.agent_name}\n\n"
                f"{b.output}\n"
            )
        return "\n---\n".join(parts) if parts else "No results."

    def render_summary(self):
        """Print a Rich summary table of all branch results."""
        table = Table(title="Parallel Execution Summary", border_style="cyan")
        table.add_column("Mode", style="bold yellow")
        table.add_column("Agent")
        table.add_column("Status")
        table.add_column("Tools")
        table.add_column("Duration")

        for b in self.branches:
            status = "[green]✅ OK[/green]" if b.success else f"[red]❌ {b.error[:30] if b.error else 'Error'}[/red]"
            table.add_row(
                b.mode,
                b.agent_name,
                status,
                str(b.tool_count),
                f"{b.duration_ms}ms",
            )
        console.print(table)


# ─────────────────────────────────────────────────────────────────────────────
# Parallel Runner
# ─────────────────────────────────────────────────────────────────────────────

class ParallelRunner:
    """
    Runs multiple CAI agents concurrently using asyncio.gather.

    Each agent gets its own task + memory context. Results are merged
    into a ParallelResult with per-branch outputs and combined findings.
    """

    def __init__(
        self,
        modes: list[str],
        max_turns: int = 20,
        memory_session_id: Optional[str] = None,
    ):
        self.modes = modes
        self.max_turns = max_turns
        self.memory_session_id = memory_session_id

    async def _run_branch(
        self,
        mode: str,
        task: str,
        target: Optional[str] = None,
        thinking_config=None,
    ) -> AgentBranchResult:
        """Run a single agent branch and capture its result."""
        from hunt3rz.agents.triage import get_agent
        from hunt3rz.thinking import run_with_thinking, ThinkingConfig

        cfg = thinking_config or ThinkingConfig.from_env()
        agent = get_agent(mode)
        start = time.time()

        # Prepend target to task
        input_text = f"Target: {target}\n\nTask: {task}" if target else task

        try:
            result, tracker = await run_with_thinking(
                agent=agent,
                input_text=input_text,
                max_turns=self.max_turns,
                thinking_config=cfg,
                memory_session_id=self.memory_session_id,
            )
            duration = int((time.time() - start) * 1000)
            output = str(result.final_output)
            return AgentBranchResult(
                mode=mode,
                agent_name=agent.name,
                output=output,
                success=True,
                duration_ms=duration,
                tool_count=sum(1 for s in tracker.steps if s.tool_used),
                steps=tracker.steps,
            )
        except Exception as e:
            duration = int((time.time() - start) * 1000)
            return AgentBranchResult(
                mode=mode,
                agent_name=agent.name,
                output="",
                success=False,
                error=str(e)[:200],
                duration_ms=duration,
            )

    async def run(
        self,
        task: str,
        target: Optional[str] = None,
        thinking_config=None,
    ) -> ParallelResult:
        """
        Launch all agent branches concurrently and return merged results.

        Args:
            task: The security task description
            target: Target host/URL/IP
            thinking_config: ThinkingConfig for all sub-agents

        Returns:
            ParallelResult with all branch outputs merged
        """
        start = time.time()

        console.print(
            Panel(
                f"[bold]Running [cyan]{len(self.modes)}[/cyan] agents in parallel:[/bold] "
                + " | ".join(f"[yellow]{m}[/yellow]" for m in self.modes),
                title="🚀 Parallel Execution",
                border_style="magenta",
            )
        )

        # Launch all branches concurrently
        coros = [
            self._run_branch(mode, task, target, thinking_config)
            for mode in self.modes
        ]
        branches: list[AgentBranchResult] = await asyncio.gather(*coros)

        total = int((time.time() - start) * 1000)
        result = ParallelResult(
            branches=list(branches),
            total_duration_ms=total,
            task=task,
            target=target or "",
        )

        # Save combined output to memory
        if self.memory_session_id:
            from hunt3rz.memory.database import memory
            memory.add_message(
                self.memory_session_id,
                "assistant",
                result.combined_output()[:4000],
            )

        return result


# ─────────────────────────────────────────────────────────────────────────────
# Convenience function
# ─────────────────────────────────────────────────────────────────────────────

async def run_parallel(
    modes: list[str],
    task: str,
    target: Optional[str] = None,
    max_turns: int = 20,
    memory_session_id: Optional[str] = None,
    thinking_config=None,
) -> ParallelResult:
    """
    Shortcut to run multiple agents in parallel.

    Example:
        result = await run_parallel(
            modes=["osint", "network", "bughunter"],
            task="Map the attack surface",
            target="dvwa.csalab.app",
        )
    """
    runner = ParallelRunner(
        modes=modes,
        max_turns=max_turns,
        memory_session_id=memory_session_id,
    )
    return await runner.run(task, target, thinking_config)
