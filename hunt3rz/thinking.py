"""
hunt3rz/thinking.py
──────────────────────
Extended thinking / reasoning support for hunt3rz agents.

Implements:
1. ThinkingConfig — budget_tokens, detailed mode
2. Thinking-aware runner that injects thinking into Claude calls
3. Token-efficient thinking prompt wrapper
4. ReasoningTracker — captures and displays reasoning steps
"""

import asyncio
import os
import time
from dataclasses import dataclass, field
from typing import Optional, Callable, Any

from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.live import Live
from rich.spinner import Spinner

console = Console()


# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ThinkingConfig:
    """
    Configuration for extended reasoning / thinking mode.

    Claude extended thinking is triggered by passing `thinking` parameter
    in the API call. This class holds budget and display preferences.
    """
    enabled: bool = True
    budget_tokens: int = 8000           # Tokens allocated for internal reasoning
    show_thinking: bool = True          # Display thinking blocks in terminal
    thinking_prefix: str = "💭"         # Prefix for thinking output
    stream_thinking: bool = True        # Stream thinking tokens as they arrive

    @classmethod
    def from_env(cls) -> "ThinkingConfig":
        """Load thinking config from environment variables."""
        return cls(
            enabled=os.getenv("HUNT3RZ_THINKING", "true").lower() == "true",
            budget_tokens=int(os.getenv("HUNT3RZ_THINKING_BUDGET", "8000")),
            show_thinking=os.getenv("HUNT3RZ_SHOW_THINKING", "true").lower() == "true",
            stream_thinking=os.getenv("HUNT3RZ_STREAM_THINKING", "true").lower() == "true",
        )

    def to_api_param(self) -> dict:
        """
        Return the thinking parameter dict for direct Anthropic API calls.
        
        Example usage in raw API call:
            client.messages.create(
                model="claude-3-7-sonnet-20250219",
                thinking=config.to_api_param(),
                ...
            )
        """
        if not self.enabled:
            return {}
        return {
            "type": "enabled",
            "budget_tokens": self.budget_tokens,
        }


# ─────────────────────────────────────────────────────────────────────────────
# Reasoning Step Tracker
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ReasoningStep:
    """A single reasoning step captured from agent output."""
    index: int
    content: str
    tool_used: Optional[str] = None
    duration_ms: int = 0
    timestamp: float = field(default_factory=time.time)


class ReasoningTracker:
    """
    Tracks and displays agent reasoning steps in real-time.
    
    Works with CAI's streaming events to capture intermediate thinking.
    Can also be used in non-streaming mode by processing RunResult.
    """

    def __init__(self, config: Optional[ThinkingConfig] = None):
        self.config = config or ThinkingConfig.from_env()
        self.steps: list[ReasoningStep] = []
        self._step_index = 0

    def add_step(
        self,
        content: str,
        tool_used: Optional[str] = None,
        duration_ms: int = 0,
    ) -> ReasoningStep:
        """Record a new reasoning step."""
        step = ReasoningStep(
            index=self._step_index,
            content=content,
            tool_used=tool_used,
            duration_ms=duration_ms,
        )
        self.steps.append(step)
        self._step_index += 1
        if self.config.show_thinking:
            self._display_step(step)
        return step

    def _display_step(self, step: ReasoningStep):
        """Render a reasoning step to the terminal."""
        icon = "🔧" if step.tool_used else "💭"
        title = f"{icon} Step {step.index + 1}"
        if step.tool_used:
            title += f" — [bold yellow]{step.tool_used}[/bold yellow]"
        if step.duration_ms:
            title += f" [dim]({step.duration_ms}ms)[/dim]"

        console.print(
            Panel(
                Text(step.content[:500] + ("..." if len(step.content) > 500 else ""),
                     style="dim"),
                title=title,
                border_style="blue",
                expand=False,
            )
        )

    def display_summary(self):
        """Print a summary of all reasoning steps."""
        if not self.steps:
            return
        tool_steps = [s for s in self.steps if s.tool_used]
        think_steps = [s for s in self.steps if not s.tool_used]
        console.print(
            f"\n[dim]Reasoning: {len(think_steps)} thinking steps, "
            f"{len(tool_steps)} tool calls[/dim]"
        )

    def to_dict_list(self) -> list[dict]:
        """Export reasoning steps as a list of dicts (for graph / memory integration)."""
        return [
            {
                "index": s.index,
                "content": s.content[:300],
                "tool": s.tool_used,
                "duration_ms": s.duration_ms,
                "timestamp": s.timestamp,
            }
            for s in self.steps
        ]

    def clear(self):
        self.steps.clear()
        self._step_index = 0


# ─────────────────────────────────────────────────────────────────────────────
# Thinking system prompt injection
# ─────────────────────────────────────────────────────────────────────────────

THINKING_SYSTEM_SUFFIX = """

## Reasoning & Thinking Mode
You have extended thinking enabled. Before each action:
1. **Think step-by-step** about what you know so far
2. **Identify the most impactful next action** from available tools
3. **Explain your reasoning** briefly before calling a tool
4. **After each tool result**, interpret the output before the next step
5. **Prioritize depth over breadth** — fully explore one path before pivoting

Verbalize your internal reasoning using this format:
```
[THINKING] ... reasoning about the situation ...
[ACTION] I will use <tool> because ...
[RESULT ANALYSIS] The tool showed ... which means ...
```
"""


def inject_thinking_prompt(base_instructions: str, config: Optional[ThinkingConfig] = None) -> str:
    """
    Append thinking guidance to an agent's system prompt.

    Args:
        base_instructions: Original agent instructions
        config: ThinkingConfig (uses env defaults if None)

    Returns:
        Extended instructions with thinking guidance
    """
    cfg = config or ThinkingConfig.from_env()
    if not cfg.enabled:
        return base_instructions
    return base_instructions + THINKING_SYSTEM_SUFFIX


# ─────────────────────────────────────────────────────────────────────────────
# Thinking-aware Runner wrapper
# ─────────────────────────────────────────────────────────────────────────────

async def run_with_thinking(
    agent,
    input_text: str,
    max_turns: int = 30,
    thinking_config: Optional[ThinkingConfig] = None,
    memory_session_id: Optional[str] = None,
    on_step: Optional[Callable[[ReasoningStep], None]] = None,
) -> tuple[Any, ReasoningTracker]:
    """
    Run a CAI agent with extended thinking tracking.

    Wraps Runner.run_streamed() to capture and display reasoning steps
    in real-time. Integrates with the reasoning tracker for graph building.

    Args:
        agent: CAI Agent instance to run
        input_text: User input / task
        max_turns: Max agent turns
        thinking_config: ThinkingConfig (env defaults if None)
        memory_session_id: If set, logs steps to the memory system
        on_step: Optional callback for each reasoning step

    Returns:
        (RunResult, ReasoningTracker) tuple
    """
    from cai.sdk.agents import Runner

    cfg = thinking_config or ThinkingConfig.from_env()
    tracker = ReasoningTracker(config=cfg)
    last_tool: Optional[str] = None
    step_start = time.time()

    result = await Runner.run(agent, input_text, max_turns=max_turns)

    # Extract reasoning from result new_items
    for item in getattr(result, "new_items", []):
        item_type = type(item).__name__

        if "ToolCall" in item_type:
            tool_name = getattr(item, "name", None) or getattr(item, "tool_name", "unknown")
            last_tool = tool_name
            step_start = time.time()

        elif "ToolCallOutput" in item_type:
            duration = int((time.time() - step_start) * 1000)
            out = getattr(item, "output", "") or ""
            step = tracker.add_step(
                content=str(out)[:500],
                tool_used=last_tool,
                duration_ms=duration,
            )
            if on_step:
                on_step(step)
            # Log to memory
            if memory_session_id and last_tool:
                from hunt3rz.memory.database import memory
                memory.log_tool(
                    session_id=memory_session_id,
                    tool_name=last_tool,
                    input_args=None,
                    output=str(out)[:2000],
                    duration_ms=duration,
                    success=True,
                )
            last_tool = None

        elif "MessageOutput" in item_type or "TextOutput" in item_type:
            content = getattr(item, "content", "") or getattr(item, "text", "") or ""
            if content:
                tracker.add_step(content=str(content)[:300])

    tracker.display_summary()
    return result, tracker


# ─────────────────────────────────────────────────────────────────────────────
# Loop Thinking Agent — think → act → reflect cycles
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class LoopIteration:
    """A single iteration in the thinking loop."""
    index: int
    hypothesis: str
    actions_taken: list[str] = field(default_factory=list)
    findings: str = ""
    confidence: float = 0.0        # 0.0–1.0 confidence in completion
    should_stop: bool = False
    duration_ms: int = 0


class ThinkingLoop:
    """
    Autonomous think → act → reflect cycle agent.

    Each iteration:
    1. THINK  — Extended thinking: reason about current state + form hypothesis
    2. ACT    — Run tools based on the hypothesis
    3. REFLECT — Analyze results, update confidence, decide whether to continue

    Stops when:
    - A flag/answer is found (auto-detected in output)
    - Confidence exceeds threshold
    - Max iterations reached
    - Agent decides to stop

    Usage:
        loop = ThinkingLoop(max_iterations=10, confidence_threshold=0.9)
        result = await loop.run(agent, task, target="10.10.10.5")
    """

    LOOP_PROMPT_TEMPLATE = """
## Iteration {index} of {max_iterations}

### Previous Context
{accumulated_context}

### Current Hypothesis
{hypothesis}

### Instructions for this iteration
1. **Think deeply** about the current situation using extended thinking
2. **Run 1-3 focused tools** to test your hypothesis or advance the task
3. **Analyze the results** carefully
4. At the end of your response, include:
   ```
   [HYPOTHESIS_NEXT] <your updated hypothesis for the next iteration>
   [CONFIDENCE] <0-100 — how confident you are that the task is complete>
   [CONTINUE] <YES or NO — should the loop continue?>
   [FINDING] <if you found something important, state it here>
   ```

Task: {task}
Target: {target}
"""

    def __init__(
        self,
        max_iterations: int = 10,
        confidence_threshold: float = 0.85,
        memory_session_id: Optional[str] = None,
    ):
        self.max_iterations = max_iterations
        self.confidence_threshold = confidence_threshold
        self.memory_session_id = memory_session_id
        self.iterations: list[LoopIteration] = []

    def _parse_loop_markers(self, output: str) -> dict:
        """Extract structured markers from agent output."""
        import re
        result = {
            "hypothesis_next": "",
            "confidence": 0.0,
            "continue": True,
            "finding": "",
        }
        # Extract markers
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("[HYPOTHESIS_NEXT]"):
                result["hypothesis_next"] = line.replace("[HYPOTHESIS_NEXT]", "").strip()
            elif line.startswith("[CONFIDENCE]"):
                try:
                    val = re.search(r"\d+", line)
                    result["confidence"] = float(val.group()) / 100 if val else 0.0
                except Exception:
                    pass
            elif line.startswith("[CONTINUE]"):
                result["continue"] = "YES" in line.upper()
            elif line.startswith("[FINDING]"):
                result["finding"] = line.replace("[FINDING]", "").strip()

        # Auto-detect flags/success keywords
        output_lower = output.lower()
        flag_patterns = ["flag{", "ctf{", "htb{", "thm{", "picoctf{"]
        if any(p in output_lower for p in flag_patterns):
            result["continue"] = False
            result["confidence"] = 1.0
            result["finding"] = result["finding"] or "FLAG FOUND"

        return result

    async def run(
        self,
        agent,
        task: str,
        target: Optional[str] = None,
        thinking_config: Optional[ThinkingConfig] = None,
        on_iteration: Optional[Callable[[LoopIteration], None]] = None,
    ) -> tuple[str, list[LoopIteration]]:
        """
        Run the think→act→reflect loop until stopping condition.

        Args:
            agent: CAI Agent to use
            task: Security task description
            target: Target host/URL/IP
            thinking_config: Thinking config (env defaults if None)
            on_iteration: Optional callback called after each iteration

        Returns:
            (final_output: str, iterations: list[LoopIteration])
        """
        cfg = thinking_config or ThinkingConfig.from_env()
        accumulated_context = ""
        current_hypothesis = f"Initial investigation of {target or task}"
        final_output = ""

        console.print(Panel(
            f"[bold]Loop Thinking Mode[/bold]\n"
            f"Max iterations: [cyan]{self.max_iterations}[/cyan] | "
            f"Stop threshold: [yellow]{int(self.confidence_threshold * 100)}%[/yellow]\n"
            f"Target: {target or 'N/A'}",
            title="🔄 Think → Act → Reflect Loop",
            border_style="magenta",
        ))

        for i in range(self.max_iterations):
            iteration = LoopIteration(index=i + 1, hypothesis=current_hypothesis)
            start = time.time()

            console.rule(
                f"[bold cyan]🔄 Iteration {i + 1}/{self.max_iterations}[/bold cyan] "
                f"— Hypothesis: {current_hypothesis[:60]}..."
            )

            # Build prompt for this iteration
            prompt = self.LOOP_PROMPT_TEMPLATE.format(
                index=i + 1,
                max_iterations=self.max_iterations,
                accumulated_context=accumulated_context[-3000:] or "No previous context.",
                hypothesis=current_hypothesis,
                task=task,
                target=target or "not specified",
            )

            try:
                result, tracker = await run_with_thinking(
                    agent=agent,
                    input_text=prompt,
                    max_turns=10,
                    thinking_config=cfg,
                    memory_session_id=self.memory_session_id,
                )
                output = str(result.final_output)
                duration = int((time.time() - start) * 1000)

                # Parse loop markers
                parsed = self._parse_loop_markers(output)
                iteration.actions_taken = [s.tool_used for s in tracker.steps if s.tool_used]
                iteration.findings = parsed["finding"]
                iteration.confidence = parsed["confidence"]
                iteration.duration_ms = duration

                # Accumulate context
                context_entry = (
                    f"### Iteration {i + 1} (confidence={int(parsed['confidence'] * 100)}%)\n"
                    f"Hypothesis: {current_hypothesis}\n"
                    f"Actions: {', '.join(iteration.actions_taken) or 'none'}\n"
                    f"Result summary: {output[:500]}\n"
                )
                if parsed["finding"]:
                    context_entry += f"**FINDING: {parsed['finding']}**\n"
                accumulated_context += context_entry

                final_output = output

                # Log iteration to memory
                if self.memory_session_id:
                    from hunt3rz.memory.database import memory
                    memory.add_message(
                        self.memory_session_id,
                        "assistant",
                        f"[Loop iteration {i + 1}]\n{output[:2000]}",
                    )
                    if parsed["finding"]:
                        memory.save_finding(
                            session_id=self.memory_session_id,
                            title=f"Loop Finding (iter {i + 1})",
                            description=parsed["finding"],
                            severity="INFO",
                            target=target,
                        )

                console.print(
                    f"[green]✅ Iter {i + 1}[/green] | "
                    f"Tools: {len(iteration.actions_taken)} | "
                    f"Confidence: {int(parsed['confidence'] * 100)}% | "
                    f"{duration}ms"
                    + (f" | [bold yellow]FINDING: {parsed['finding']}[/bold yellow]"
                       if parsed["finding"] else "")
                )

                # Update hypothesis for next iteration
                current_hypothesis = parsed["hypothesis_next"] or current_hypothesis

                # Check stopping conditions
                if not parsed["continue"]:
                    iteration.should_stop = True
                    console.print("[bold green]🏁 Agent decided to stop — task complete.[/bold green]")
                    self.iterations.append(iteration)
                    break
                if parsed["confidence"] >= self.confidence_threshold:
                    iteration.should_stop = True
                    console.print(
                        f"[bold green]🏁 Confidence threshold reached "
                        f"({int(parsed['confidence'] * 100)}% ≥ "
                        f"{int(self.confidence_threshold * 100)}%)[/bold green]"
                    )
                    self.iterations.append(iteration)
                    break

            except Exception as e:
                duration = int((time.time() - start) * 1000)
                iteration.duration_ms = duration
                console.print(f"[red]❌ Iteration {i + 1} error: {e}[/red]")

            if on_iteration:
                on_iteration(iteration)

            self.iterations.append(iteration)

        # Summary
        total_tools = sum(len(it.actions_taken) for it in self.iterations)
        total_time = sum(it.duration_ms for it in self.iterations)
        findings = [it.findings for it in self.iterations if it.findings]

        console.print(Panel(
            f"[bold]Loop Complete[/bold] — {len(self.iterations)} iterations\n"
            f"Total tools used: {total_tools}\n"
            f"Total time: {total_time // 1000}s\n"
            + (f"Key findings: {' | '.join(findings)}" if findings else "No key findings flagged."),
            border_style="green",
        ))

        return final_output, self.iterations
