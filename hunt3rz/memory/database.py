"""
hunt3rz/memory/database.py
────────────────────────────
SQLite-based persistent memory for hunt3rz agent sessions.

Stores:
- Sessions    → hunt metadata (mode, target, date, status)
- Findings    → discovered vulnerabilities / flags / intel
- Tool logs   → every tool call with input/output/duration
- Targets     → scoped targets with notes and status
- Messages    → full conversation history (for context recall)
"""

import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

# Default DB location — can be overridden via env var HUNT3RZ_DB_PATH
DEFAULT_DB_PATH = Path.home() / ".hunt3rz" / "memory.db"


# ─────────────────────────────────────────────────────────────────────────────
# Schema DDL
# ─────────────────────────────────────────────────────────────────────────────

_SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,
    mode        TEXT NOT NULL,
    target      TEXT,
    task        TEXT,
    status      TEXT DEFAULT 'active',   -- active | completed | failed
    model       TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    metadata    TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS findings (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL,
    severity    TEXT NOT NULL,           -- CRITICAL | HIGH | MEDIUM | LOW | INFO | FLAG
    title       TEXT NOT NULL,
    description TEXT,
    evidence    TEXT,                    -- raw output, PoC, etc.
    target      TEXT,
    tags        TEXT DEFAULT '[]',       -- JSON list of strings
    created_at  TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id)
);

CREATE TABLE IF NOT EXISTS tool_logs (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL,
    tool_name   TEXT NOT NULL,
    input_args  TEXT,                    -- JSON of call args
    output      TEXT,
    duration_ms INTEGER,
    success     INTEGER DEFAULT 1,       -- 1=ok, 0=error
    created_at  TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id)
);

CREATE TABLE IF NOT EXISTS targets (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL,
    host        TEXT NOT NULL,
    ip          TEXT,
    open_ports  TEXT DEFAULT '[]',       -- JSON list of ints
    services    TEXT DEFAULT '{}',       -- JSON {port: service_info}
    os          TEXT,
    notes       TEXT,
    status      TEXT DEFAULT 'pending',  -- pending | scanning | complete
    updated_at  TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id)
);

CREATE TABLE IF NOT EXISTS messages (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL,
    role        TEXT NOT NULL,           -- user | assistant | tool
    content     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id)
);

CREATE INDEX IF NOT EXISTS idx_findings_session ON findings(session_id);
CREATE INDEX IF NOT EXISTS idx_tool_logs_session ON tool_logs(session_id);
CREATE INDEX IF NOT EXISTS idx_targets_session ON targets(session_id);
CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id);
"""


# ─────────────────────────────────────────────────────────────────────────────
# Dataclasses (typed row representations)
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Session:
    id: str
    mode: str
    target: Optional[str]
    task: Optional[str]
    status: str
    model: Optional[str]
    created_at: str
    updated_at: str
    metadata: dict = field(default_factory=dict)


@dataclass
class Finding:
    id: str
    session_id: str
    severity: str
    title: str
    description: Optional[str]
    evidence: Optional[str]
    target: Optional[str]
    tags: list[str]
    created_at: str


@dataclass
class ToolLog:
    id: str
    session_id: str
    tool_name: str
    input_args: Optional[dict]
    output: Optional[str]
    duration_ms: int
    success: bool
    created_at: str


# ─────────────────────────────────────────────────────────────────────────────
# Database Manager
# ─────────────────────────────────────────────────────────────────────────────

class Hunt3rzMemory:
    """
    SQLite-backed persistent memory for hunt3rz agent sessions.

    Usage:
        mem = Hunt3rzMemory()
        session_id = mem.create_session(mode="ctf", target="10.10.10.5")
        mem.add_finding(session_id, "HIGH", "SQL Injection", "Found in /login")
        mem.log_tool(session_id, "nmap_scan", {"target": "10.10.10.5"}, output, 1500)
        context = mem.get_session_context(session_id)
    """

    def __init__(self, db_path: Optional[Path] = None):
        import os
        self.db_path = Path(os.getenv("HUNT3RZ_DB_PATH", str(db_path or DEFAULT_DB_PATH)))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self):
        with self._conn() as conn:
            conn.executescript(_SCHEMA_SQL)

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path, detect_types=sqlite3.PARSE_DECLTYPES)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _now(self) -> str:
        return datetime.utcnow().isoformat() + "Z"

    def _uid(self) -> str:
        return str(uuid.uuid4())

    # ── Sessions ──────────────────────────────────────────────────────────────

    def create_session(
        self,
        mode: str,
        target: Optional[str] = None,
        task: Optional[str] = None,
        model: Optional[str] = None,
        metadata: Optional[dict] = None,
    ) -> str:
        """Create a new hunt session. Returns the session_id."""
        sid = self._uid()
        now = self._now()
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO sessions (id, mode, target, task, status, model, created_at, updated_at, metadata) "
                "VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)",
                (sid, mode, target, task, model, now, now, json.dumps(metadata or {})),
            )
        return sid

    def get_session(self, session_id: str) -> Optional[Session]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE id=?", (session_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["metadata"] = json.loads(d["metadata"] or "{}")
        return Session(**d)

    def list_sessions(self, mode: Optional[str] = None, limit: int = 20) -> list[dict]:
        sql = "SELECT id, mode, target, task, status, model, created_at FROM sessions"
        params: list = []
        if mode:
            sql += " WHERE mode=?"
            params.append(mode)
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self._conn() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def update_session_status(self, session_id: str, status: str):
        with self._conn() as conn:
            conn.execute(
                "UPDATE sessions SET status=?, updated_at=? WHERE id=?",
                (status, self._now(), session_id),
            )

    # ── Findings ──────────────────────────────────────────────────────────────

    def add_finding(
        self,
        session_id: str,
        severity: str,
        title: str,
        description: Optional[str] = None,
        evidence: Optional[str] = None,
        target: Optional[str] = None,
        tags: Optional[list[str]] = None,
    ) -> str:
        """Record a security finding. Returns finding_id."""
        fid = self._uid()
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO findings (id, session_id, severity, title, description, evidence, target, tags, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (fid, session_id, severity, title, description, evidence, target, json.dumps(tags or []), self._now()),
            )
        return fid

    def get_findings(self, session_id: str, severity: Optional[str] = None) -> list[dict]:
        sql = "SELECT * FROM findings WHERE session_id=?"
        params: list = [session_id]
        if severity:
            sql += " AND severity=?"
            params.append(severity)
        sql += " ORDER BY created_at DESC"
        with self._conn() as conn:
            rows = conn.execute(sql, params).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            d["tags"] = json.loads(d["tags"] or "[]")
            results.append(d)
        return results

    def search_findings(self, query: str, limit: int = 10) -> list[dict]:
        """Full-text search across all findings (title + description)."""
        sql = (
            "SELECT * FROM findings WHERE "
            "title LIKE ? OR description LIKE ? "
            "ORDER BY created_at DESC LIMIT ?"
        )
        like = f"%{query}%"
        with self._conn() as conn:
            rows = conn.execute(sql, (like, like, limit)).fetchall()
        return [dict(r) for r in rows]

    # ── Tool Logs ─────────────────────────────────────────────────────────────

    def log_tool(
        self,
        session_id: str,
        tool_name: str,
        input_args: Optional[dict],
        output: Optional[str],
        duration_ms: int = 0,
        success: bool = True,
    ) -> str:
        """Log a tool call. Returns log_id."""
        lid = self._uid()
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO tool_logs (id, session_id, tool_name, input_args, output, duration_ms, success, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    lid, session_id, tool_name,
                    json.dumps(input_args) if input_args else None,
                    output[:5000] if output else None,  # Truncate very long outputs
                    duration_ms,
                    1 if success else 0,
                    self._now(),
                ),
            )
        return lid

    def get_tool_history(self, session_id: str, tool_name: Optional[str] = None) -> list[dict]:
        sql = "SELECT * FROM tool_logs WHERE session_id=?"
        params: list = [session_id]
        if tool_name:
            sql += " AND tool_name=?"
            params.append(tool_name)
        sql += " ORDER BY created_at ASC"
        with self._conn() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    # ── Targets ───────────────────────────────────────────────────────────────

    def upsert_target(
        self,
        session_id: str,
        host: str,
        ip: Optional[str] = None,
        open_ports: Optional[list[int]] = None,
        services: Optional[dict] = None,
        os: Optional[str] = None,
        notes: Optional[str] = None,
        status: str = "pending",
    ) -> str:
        """Insert or update a target record. Returns target_id."""
        # Check if target exists for this session
        with self._conn() as conn:
            row = conn.execute(
                "SELECT id FROM targets WHERE session_id=? AND host=?", (session_id, host)
            ).fetchone()
            if row:
                tid = row["id"]
                conn.execute(
                    "UPDATE targets SET ip=COALESCE(?,ip), open_ports=COALESCE(?,open_ports), "
                    "services=COALESCE(?,services), os=COALESCE(?,os), notes=COALESCE(?,notes), "
                    "status=?, updated_at=? WHERE id=?",
                    (
                        ip,
                        json.dumps(open_ports) if open_ports is not None else None,
                        json.dumps(services) if services is not None else None,
                        os, notes, status, self._now(), tid,
                    ),
                )
            else:
                tid = self._uid()
                conn.execute(
                    "INSERT INTO targets (id, session_id, host, ip, open_ports, services, os, notes, status, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        tid, session_id, host, ip,
                        json.dumps(open_ports or []),
                        json.dumps(services or {}),
                        os, notes, status, self._now(),
                    ),
                )
        return tid

    def get_targets(self, session_id: str) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM targets WHERE session_id=?", (session_id,)).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            d["open_ports"] = json.loads(d["open_ports"] or "[]")
            d["services"] = json.loads(d["services"] or "{}")
            results.append(d)
        return results

    # ── Messages ──────────────────────────────────────────────────────────────

    def add_message(self, session_id: str, role: str, content: str) -> str:
        mid = self._uid()
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO messages (id, session_id, role, content, created_at) VALUES (?, ?, ?, ?, ?)",
                (mid, session_id, role, content, self._now()),
            )
        return mid

    def get_messages(self, session_id: str, limit: int = 50) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM messages WHERE session_id=? ORDER BY created_at ASC LIMIT ?",
                (session_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # ── Context Generation ────────────────────────────────────────────────────

    def get_session_context(self, session_id: str) -> str:
        """
        Generate a rich text context summary for the AI agent.
        Includes session info, discovered targets, findings, and recent tool history.
        Designed to be injected into the agent system prompt for memory recall.
        """
        session = self.get_session(session_id)
        if not session:
            return ""

        lines = [
            f"## Hunt3rz Memory — Session {session_id[:8]}",
            f"Mode: {session.mode} | Target: {session.target or 'N/A'} | Status: {session.status}",
            f"Task: {session.task or 'N/A'}",
            "",
        ]

        # Targets
        targets = self.get_targets(session_id)
        if targets:
            lines.append("### Discovered Targets")
            for t in targets:
                ports = ", ".join(str(p) for p in t["open_ports"][:10]) or "unknown"
                lines.append(f"- **{t['host']}** ({t.get('ip', '?')}) | Ports: {ports} | OS: {t.get('os', '?')}")
            lines.append("")

        # Findings summary
        findings = self.get_findings(session_id)
        if findings:
            lines.append("### Security Findings")
            for f in findings[:15]:
                lines.append(f"- [{f['severity']}] {f['title']} @ {f.get('target', '?')}")
            lines.append("")

        # Recent tool history
        tools = self.get_tool_history(session_id)
        if tools:
            lines.append("### Recent Tool Activity")
            for t in tools[-10:]:
                status = "✅" if t["success"] else "❌"
                lines.append(f"- {status} `{t['tool_name']}` ({t['duration_ms']}ms)")
            lines.append("")

        return "\n".join(lines)

    def get_summary_stats(self, session_id: str) -> dict:
        """Return quick summary stats for a session."""
        with self._conn() as conn:
            findings = conn.execute(
                "SELECT severity, COUNT(*) as cnt FROM findings WHERE session_id=? GROUP BY severity",
                (session_id,)
            ).fetchall()
            tool_count = conn.execute(
                "SELECT COUNT(*) FROM tool_logs WHERE session_id=?", (session_id,)
            ).fetchone()[0]
            target_count = conn.execute(
                "SELECT COUNT(*) FROM targets WHERE session_id=?", (session_id,)
            ).fetchone()[0]

        return {
            "findings_by_severity": {r["severity"]: r["cnt"] for r in findings},
            "tool_calls": tool_count,
            "targets_discovered": target_count,
        }


# ── Global singleton ──────────────────────────────────────────────────────────
memory = Hunt3rzMemory()
