"""
hunt3rz/graph/tracker.py
──────────────────────────
Execution graph tracker — records the agent's start-to-end process as a DAG
(Directed Acyclic Graph), then renders it in the terminal using Rich or exports
it as Mermaid markdown for documentation.

Graph nodes:
  START → [Triage] → [Agent Mode] → [Tool A] → [Tool B] → ... → [Finding] → END

Each run generates a full process graph showing what happened, in what order,
with timings and outcomes.
"""

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from datetime import datetime

from rich.console import Console
from rich.tree import Tree
from rich.text import Text
from rich import print as rprint

console = Console()


# ─────────────────────────────────────────────────────────────────────────────
# Node types
# ─────────────────────────────────────────────────────────────────────────────

class NodeType(str, Enum):
    START       = "start"
    END         = "end"
    AGENT       = "agent"
    TOOL        = "tool"
    HANDOFF     = "handoff"
    FINDING     = "finding"
    GUARDRAIL   = "guardrail"
    THINKING    = "thinking"


# Node status
class NodeStatus(str, Enum):
    PENDING   = "pending"
    RUNNING   = "running"
    SUCCESS   = "success"
    FAILED    = "failed"
    BLOCKED   = "blocked"


_STATUS_ICON = {
    NodeStatus.PENDING:  "⏳",
    NodeStatus.RUNNING:  "🔄",
    NodeStatus.SUCCESS:  "✅",
    NodeStatus.FAILED:   "❌",
    NodeStatus.BLOCKED:  "🚫",
}

_TYPE_ICON = {
    NodeType.START:     "🚀",
    NodeType.END:       "🏁",
    NodeType.AGENT:     "🤖",
    NodeType.TOOL:      "🔧",
    NodeType.HANDOFF:   "🔀",
    NodeType.FINDING:   "🎯",
    NodeType.GUARDRAIL: "🛡️",
    NodeType.THINKING:  "💭",
}


# ─────────────────────────────────────────────────────────────────────────────
# Graph node and edge
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class GraphNode:
    id: str
    label: str
    node_type: NodeType
    status: NodeStatus = NodeStatus.PENDING
    metadata: dict = field(default_factory=dict)
    started_at: Optional[float] = None
    ended_at: Optional[float] = None
    output_snippet: str = ""

    @property
    def duration_ms(self) -> int:
        if self.started_at and self.ended_at:
            return int((self.ended_at - self.started_at) * 1000)
        return 0

    @property
    def icon(self) -> str:
        return _TYPE_ICON.get(self.node_type, "•")

    @property
    def status_icon(self) -> str:
        return _STATUS_ICON.get(self.status, "?")


@dataclass
class GraphEdge:
    from_id: str
    to_id: str
    label: str = ""


# ─────────────────────────────────────────────────────────────────────────────
# Process Graph
# ─────────────────────────────────────────────────────────────────────────────

class ProcessGraph:
    """
    Directed Acyclic Graph tracking the full hunt3rz execution process.

    Records every agent, tool call, handoff, finding, and guardrail check
    from session start to finish.
    """

    def __init__(self, session_id: str = "", mode: str = "", target: str = ""):
        self.session_id = session_id
        self.mode = mode
        self.target = target
        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[GraphEdge] = []
        self._node_counter = 0
        self._last_node_id: Optional[str] = None
        self.created_at = datetime.utcnow().isoformat()

        # Add START node automatically
        self._add_node("start", "START", NodeType.START, NodeStatus.SUCCESS)

    def _uid(self, prefix: str = "n") -> str:
        self._node_counter += 1
        return f"{prefix}_{self._node_counter:04d}"

    def _add_node(
        self,
        node_id: str,
        label: str,
        node_type: NodeType,
        status: NodeStatus = NodeStatus.PENDING,
        metadata: Optional[dict] = None,
        connect_from: Optional[str] = None,
        edge_label: str = "",
    ) -> GraphNode:
        node = GraphNode(
            id=node_id,
            label=label,
            node_type=node_type,
            status=status,
            metadata=metadata or {},
            started_at=time.time(),
        )
        self.nodes[node_id] = node
        # Auto-connect from last node or explicit from_id
        from_id = connect_from or self._last_node_id
        if from_id and from_id != node_id:
            self.edges.append(GraphEdge(from_id=from_id, to_id=node_id, label=edge_label))
        self._last_node_id = node_id
        return node

    # ── Public API ────────────────────────────────────────────────────────────

    def agent_start(self, agent_name: str) -> str:
        """Record an agent starting. Returns node_id."""
        nid = self._uid("agent")
        self._add_node(nid, agent_name, NodeType.AGENT, NodeStatus.RUNNING,
                       connect_from="start", edge_label="route")
        return nid

    def agent_end(self, node_id: str, success: bool = True):
        """Mark an agent node as completed."""
        if nid := self.nodes.get(node_id):
            nid.status = NodeStatus.SUCCESS if success else NodeStatus.FAILED
            nid.ended_at = time.time()

    def tool_start(self, tool_name: str, args_summary: str = "") -> str:
        """Record a tool call starting. Returns node_id."""
        nid = self._uid("tool")
        self._add_node(nid, tool_name, NodeType.TOOL, NodeStatus.RUNNING,
                       metadata={"args": args_summary}, edge_label="call")
        return nid

    def tool_end(self, node_id: str, output_snippet: str = "", success: bool = True):
        """Mark a tool call as completed with output preview."""
        if node := self.nodes.get(node_id):
            node.status = NodeStatus.SUCCESS if success else NodeStatus.FAILED
            node.ended_at = time.time()
            node.output_snippet = output_snippet[:200]

    def handoff(self, from_agent: str, to_agent: str) -> str:
        """Record a handoff between agents."""
        nid = self._uid("handoff")
        self._add_node(nid, f"{from_agent} → {to_agent}", NodeType.HANDOFF,
                       NodeStatus.SUCCESS, edge_label="handoff")
        return nid

    def finding(self, title: str, severity: str) -> str:
        """Record a security finding node."""
        nid = self._uid("finding")
        severity_colors = {
            "CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡",
            "LOW": "🟢", "INFO": "⚪", "FLAG": "🏴",
        }
        icon = severity_colors.get(severity.upper(), "•")
        self._add_node(nid, f"{icon} [{severity}] {title}", NodeType.FINDING,
                       NodeStatus.SUCCESS, edge_label="found")
        return nid

    def guardrail_check(self, name: str, triggered: bool) -> str:
        """Record a guardrail check."""
        nid = self._uid("guard")
        status = NodeStatus.BLOCKED if triggered else NodeStatus.SUCCESS
        self._add_node(nid, f"Guardrail: {name}", NodeType.GUARDRAIL,
                       status, edge_label="check")
        return nid

    def thinking_step(self, summary: str) -> str:
        """Record a thinking/reasoning step."""
        nid = self._uid("think")
        self._add_node(nid, f"💭 {summary[:60]}", NodeType.THINKING,
                       NodeStatus.SUCCESS, edge_label="reason")
        return nid

    def end(self, summary: str = ""):
        """Finalize the graph with an END node."""
        self._add_node("end", f"END — {summary}" if summary else "END",
                       NodeType.END, NodeStatus.SUCCESS, edge_label="complete")

    # ── Rendering ─────────────────────────────────────────────────────────────

    def render_tree(self):
        """Render the process graph as a Rich tree in the terminal."""
        tree = Tree(
            f"[bold cyan]🗺  Hunt3rz Process Graph[/bold cyan] "
            f"[dim]({self.mode} @ {self.target or 'N/A'})[/dim]"
        )

        # Build a child tree from edges
        added_nodes: set[str] = set()
        node_branches: dict[str, Any] = {}

        def _add_branch(node_id: str, parent_branch):
            if node_id in added_nodes:
                return
            added_nodes.add(node_id)
            node = self.nodes.get(node_id)
            if not node:
                return
            duration = f" [dim]{node.duration_ms}ms[/dim]" if node.duration_ms > 0 else ""
            snippet = f"\n  [dim italic]{node.output_snippet}[/dim italic]" if node.output_snippet else ""
            label = (
                f"{node.status_icon} {node.icon} "
                f"[bold]{node.label}[/bold]{duration}{snippet}"
            )
            branch = parent_branch.add(label)
            node_branches[node_id] = branch
            # Find children
            for edge in self.edges:
                if edge.from_id == node_id:
                    child_label = f"[dim]─[{edge.label}]→[/dim] " if edge.label else ""
                    _add_branch(edge.to_id, branch)

        _add_branch("start", tree)

        # Add any disconnected nodes at root
        for nid in self.nodes:
            if nid not in added_nodes:
                _add_branch(nid, tree)

        console.print()
        console.print(tree)
        console.print()

    def render_stats(self):
        """Print execution statistics."""
        tool_nodes = [n for n in self.nodes.values() if n.node_type == NodeType.TOOL]
        finding_nodes = [n for n in self.nodes.values() if n.node_type == NodeType.FINDING]
        agent_nodes = [n for n in self.nodes.values() if n.node_type == NodeType.AGENT]

        total_tool_ms = sum(n.duration_ms for n in tool_nodes)
        successful_tools = sum(1 for n in tool_nodes if n.status == NodeStatus.SUCCESS)
        failed_tools = sum(1 for n in tool_nodes if n.status == NodeStatus.FAILED)

        console.print(
            f"\n[bold]📊 Execution Stats[/bold]\n"
            f"  Agents activated : {len(agent_nodes)}\n"
            f"  Tool calls       : {len(tool_nodes)} "
            f"([green]{successful_tools} ok[/green] / [red]{failed_tools} failed[/red])\n"
            f"  Findings         : {len(finding_nodes)}\n"
            f"  Total tool time  : {total_tool_ms}ms\n"
        )

    def to_mermaid(self) -> str:
        """
        Export the graph as a Mermaid flowchart string.
        Can be embedded in markdown documentation.
        """
        lines = ["```mermaid", "flowchart TD"]

        # Node definitions
        for nid, node in self.nodes.items():
            safe_id = nid.replace("-", "_")
            label = node.label.replace('"', "'")
            icon = node.icon

            shape_styles = {
                NodeType.START:     (f'(["{icon} START"])', "fill:#2ecc71,color:#fff"),
                NodeType.END:       (f'(["{icon} END"])', "fill:#e74c3c,color:#fff"),
                NodeType.AGENT:     (f'["{icon} {label}"]', "fill:#3498db,color:#fff"),
                NodeType.TOOL:      (f'["{icon} {label}"]', "fill:#9b59b6,color:#fff"),
                NodeType.HANDOFF:   (f'{{"{icon} {label}"}}', "fill:#f39c12,color:#fff"),
                NodeType.FINDING:   (f'[/"{icon} {label}"/]', "fill:#e74c3c,color:#fff"),
                NodeType.GUARDRAIL: (f'["{icon} {label}"]', "fill:#1abc9c,color:#fff"),
                NodeType.THINKING:  (f'("{icon} {label}")', "fill:#7f8c8d,color:#fff"),
            }

            shape, style = shape_styles.get(node.node_type, (f'["{label}"]', ""))
            lines.append(f"    {safe_id}{shape}")
            if style:
                lines.append(f"    style {safe_id} {style}")

        # Edges
        for edge in self.edges:
            from_id = edge.from_id.replace("-", "_")
            to_id = edge.to_id.replace("-", "_")
            arrow = f"-->|{edge.label}|" if edge.label else "-->"
            lines.append(f"    {from_id} {arrow} {to_id}")

        lines.append("```")
        return "\n".join(lines)

    def save_mermaid(self, path: str):
        """Save the Mermaid graph to a markdown file."""
        content = f"# Hunt3rz Process Graph\n\n**Session**: {self.session_id}\n\n"
        content += f"**Mode**: {self.mode} | **Target**: {self.target}\n\n"
        content += self.to_mermaid()
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        console.print(f"[green]Graph saved to:[/green] {path}")
