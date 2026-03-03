"""
hunt3rz/agents/deep_research.py
────────────────────────────────
Deep Research Pentest Agent — multi-phase, iterative reconnaissance
that feeds each phase's output into the next.

Phases:
  1. RECON       — Subdomain enum, port scan, tech fingerprint
  2. ANALYSIS    — Parse findings, map attack surface
  3. HYPOTHESIS  — Form exploitation hypotheses
  4. VERIFY      — Test each hypothesis with tools
  5. REPORT      — Structured evidence-based output

Usage:
    hunt3rz run "pentest" --mode deep --target dvwa.csalab.app
    hunt3rz run "pentest" --mode deep --target dvwa.csalab.app --deep-phases 3
"""

import asyncio
import time
from dataclasses import dataclass, field
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule

console = Console()


# ─────────────────────────────────────────────────────────────────────────────
# Phase definitions
# ─────────────────────────────────────────────────────────────────────────────

PHASES = [
    {
        "id": "recon",
        "label": "🔭 Phase 1: Reconnaissance",
        "color": "cyan",
        "prompt": (
            "You are in the RECONNAISSANCE phase. Your goal is to map the attack surface.\n"
            "Perform:\n"
            "- Subdomain enumeration (subfinder, amass, dnsx)\n"
            "- Port and service scanning (nmap)\n"
            "- Technology fingerprinting (httpx, whatweb, wappalyzer)\n"
            "- Web content discovery (feroxbuster or gobuster)\n"
            "- Certificate transparency check\n"
            "- WHOIS and DNS records (dig ANY)\n\n"
            "Collect ALL findings. Report them in a structured list with:\n"
            "  [SUBDOMAINS] ...\n"
            "  [OPEN PORTS] ...\n"
            "  [TECHNOLOGIES] ...\n"
            "  [DIRECTORIES] ...\n"
            "  [DNS RECORDS] ..."
        ),
    },
    {
        "id": "analysis",
        "label": "🔍 Phase 2: Analysis",
        "color": "yellow",
        "prompt": (
            "You are in the ANALYSIS phase. Review the RECON findings and:\n"
            "- Identify the most interesting attack vectors\n"
            "- Map out the full attack surface\n"
            "- Note any immediately suspicious findings (weak headers, old software, etc.)\n"
            "- Prioritize which leads to pursue in the verification phase\n\n"
            "Output your analysis as:\n"
            "  [ATTACK SURFACE] ...\n"
            "  [HIGH VALUE TARGETS] ...\n"
            "  [SUSPICIOUS FINDINGS] ...\n"
            "  [PRIORITY HYPOTHESES] ..."
        ),
    },
    {
        "id": "hypothesis",
        "label": "💡 Phase 3: Hypothesis Formation",
        "color": "magenta",
        "prompt": (
            "You are in the HYPOTHESIS phase. Based on the ANALYSIS, form 3-5 specific "
            "testable vulnerability hypotheses. For each:\n"
            "- State the vulnerability (e.g. SQL Injection on /login)\n"
            "- Explain WHY you suspect it (evidence from recon)\n"
            "- Define the TOOL and exact test you will run\n"
            "- Define the SUCCESS CONDITION (what proves the vulnerability)\n\n"
            "Format:\n"
            "  [HYPOTHESIS 1] ...\n"
            "  [TOOL] ...\n"
            "  [SUCCESS] ..."
        ),
    },
    {
        "id": "verify",
        "label": "🧪 Phase 4: Verification",
        "color": "red",
        "prompt": (
            "You are in the VERIFICATION phase. Test each hypothesis from Phase 3.\n"
            "For EACH hypothesis:\n"
            "- Run the planned tool with appropriate flags\n"
            "- Analyze the output carefully\n"
            "- Mark as CONFIRMED / REFUTED / INCONCLUSIVE\n"
            "- For confirmed vulnerabilities, document the exact proof (output snippet, payload)\n\n"
            "Format:\n"
            "  [HYPOTHESIS 1] CONFIRMED/REFUTED/INCONCLUSIVE\n"
            "  [EVIDENCE] ...\n"
            "  [PAYLOAD/STEPS] ..."
        ),
    },
    {
        "id": "report",
        "label": "📝 Phase 5: Final Report",
        "color": "green",
        "prompt": (
            "You are in the REPORT phase. Write a professional penetration test report.\n"
            "Include:\n"
            "## Executive Summary\n"
            "  - Target, scope, test date\n"
            "  - Total vulnerabilities: CRITICAL / HIGH / MEDIUM / LOW\n"
            "## Findings\n"
            "  For each confirmed vulnerability:\n"
            "  - Title, Severity, CVSS estimate\n"
            "  - Description\n"
            "  - Proof of Concept\n"
            "  - Impact\n"
            "  - Remediation\n"
            "## Attack Surface Map\n"
            "## Recommendations"
        ),
    },
]


# ─────────────────────────────────────────────────────────────────────────────
# Phase result
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class PhaseResult:
    phase_id: str
    label: str
    output: str
    success: bool
    duration_ms: int = 0
    tool_count: int = 0
    error: Optional[str] = None


@dataclass
class DeepResearchResult:
    """Complete multi-phase deep research result."""
    target: str
    task: str
    phases: list[PhaseResult] = field(default_factory=list)
    total_duration_ms: int = 0

    @property
    def final_report(self) -> str:
        report_phase = next((p for p in self.phases if p.phase_id == "report"), None)
        if report_phase and report_phase.success:
            return report_phase.output
        # Fallback: combine all phase outputs
        parts = []
        for p in self.phases:
            if p.success:
                parts.append(f"## {p.label}\n\n{p.output}")
        return "\n\n---\n\n".join(parts)

    @property
    def confirmed_findings_count(self) -> int:
        verify = next((p for p in self.phases if p.phase_id == "verify"), None)
        if verify:
            return verify.output.upper().count("CONFIRMED")
        return 0


# ─────────────────────────────────────────────────────────────────────────────
# Deep Research Runner
# ─────────────────────────────────────────────────────────────────────────────

class DeepResearchRunner:
    """
    Runs a multi-phase iterative pentest research loop.

    Each phase's output is fed into the next phase as accumulated context,
    creating a chain of reasoning that deepens over each iteration.
    """

    def __init__(
        self,
        max_phases: int = 5,
        max_turns_per_phase: int = 15,
        memory_session_id: Optional[str] = None,
        agent_mode: str = "bughunter",
    ):
        self.max_phases = max_phases
        self.max_turns_per_phase = max_turns_per_phase
        self.memory_session_id = memory_session_id
        self.agent_mode = agent_mode

    async def run(
        self,
        task: str,
        target: Optional[str] = None,
        thinking_config=None,
    ) -> DeepResearchResult:
        """
        Run the multi-phase deep research loop.

        Returns DeepResearchResult with all phase outputs and final report.
        """
        from hunt3rz.agents.triage import get_agent
        from hunt3rz.thinking import run_with_thinking, ThinkingConfig

        cfg = thinking_config or ThinkingConfig.from_env()
        agent = get_agent(self.agent_mode)

        phases_to_run = PHASES[:self.max_phases]
        results = DeepResearchResult(target=target or "", task=task)
        accumulated_context = ""

        console.print(Panel(
            f"[bold]Deep Research Mode[/bold] — {len(phases_to_run)} phases\n"
            f"Target: [cyan]{target or 'unspecified'}[/cyan]\n"
            f"Agent:  [yellow]{agent.name}[/yellow]",
            title="🔬 Deep Research Pentest",
            border_style="magenta",
        ))

        for phase_def in phases_to_run:
            phase_id = phase_def["id"]
            phase_label = phase_def["label"]
            color = phase_def["color"]
            phase_prompt = phase_def["prompt"]

            console.rule(f"[bold {color}]{phase_label}[/bold {color}]")

            # Build the full prompt: previous findings + current phase instructions
            target_line = f"**Target:** {target}\n\n" if target else ""
            full_prompt = (
                f"{target_line}"
                f"{accumulated_context}\n\n"
                f"---\n\n"
                f"**Current Phase Instructions:**\n\n"
                f"{phase_prompt}\n\n"
                f"**User Task:** {task}"
            ).strip()

            start = time.time()
            try:
                result, tracker = await run_with_thinking(
                    agent=agent,
                    input_text=full_prompt,
                    max_turns=self.max_turns_per_phase,
                    thinking_config=cfg,
                    memory_session_id=self.memory_session_id,
                )
                duration = int((time.time() - start) * 1000)
                output = str(result.final_output)

                phase_result = PhaseResult(
                    phase_id=phase_id,
                    label=phase_label,
                    output=output,
                    success=True,
                    duration_ms=duration,
                    tool_count=sum(1 for s in tracker.steps if s.tool_used),
                )
                results.phases.append(phase_result)

                # Accumulate context for next phase
                accumulated_context += f"\n\n## {phase_label} Results\n\n{output}"

                # Save phase to memory
                if self.memory_session_id:
                    from hunt3rz.memory.database import memory
                    memory.add_message(
                        self.memory_session_id,
                        "assistant",
                        f"[{phase_label}]\n{output[:3000]}",
                    )

                console.print(Panel(
                    output[:600] + ("..." if len(output) > 600 else ""),
                    title=f"[{color}]{phase_label} — Complete ({duration}ms, {phase_result.tool_count} tools)[/{color}]",
                    border_style=color,
                    expand=False,
                ))

            except Exception as e:
                duration = int((time.time() - start) * 1000)
                console.print(f"[red]❌ {phase_label} failed: {e}[/red]")
                results.phases.append(PhaseResult(
                    phase_id=phase_id,
                    label=phase_label,
                    output="",
                    success=False,
                    error=str(e)[:200],
                    duration_ms=duration,
                ))
                # Continue to next phase even on failure

        # Calculate total time
        results.total_duration_ms = sum(p.duration_ms for p in results.phases)

        console.print(Panel(
            f"[bold green]Deep Research Complete[/bold green]\n"
            f"Phases completed: {len([p for p in results.phases if p.success])}/{len(phases_to_run)}\n"
            f"Confirmed findings: {results.confirmed_findings_count}\n"
            f"Total time: {results.total_duration_ms // 1000}s",
            border_style="green",
        ))

        return results
