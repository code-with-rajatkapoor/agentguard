"""SQLite-backed session store for AgentGuard.

Sessions are kept in memory (the ``RUNS`` dict in ``main.py``) for speed, but
every state-changing operation is mirrored to ``data/sessions.db`` so a restart
does not lose in-flight or finished runs.

Schema:

    sessions(run_id TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at REAL NOT NULL)

``payload`` is a JSON serialisation of the session dict. Only JSON-serialisable
fields are stored; anything with a leading underscore (private helpers) is
dropped before writing and never restored.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

DB_DIR = Path(__file__).parent / "data"
DB_PATH = DB_DIR / "sessions.db"
_LOCK = threading.Lock()

# Fields that are not JSON-serialisable or are runtime-only helpers.
_DROP_KEYS = {"ai_agent", "_lock"}


def _connect() -> sqlite3.Connection:
    DB_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            run_id    TEXT PRIMARY KEY,
            payload   TEXT NOT NULL,
            updated_at REAL NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_sessions_updated_at "
        "ON sessions(updated_at)"
    )
    conn.commit()
    return conn


def save_session(session: dict[str, Any]) -> None:
    """Persist one session to SQLite (thread-safe)."""
    payload = {
        k: v for k, v in session.items() if k not in _DROP_KEYS
    }
    line = json.dumps(payload, ensure_ascii=False, default=str)
    with _LOCK:
        conn = _connect()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO sessions (run_id, payload, updated_at) "
                "VALUES (?, ?, ?)",
                (session["run_id"], line, time.time()),
            )
            conn.commit()
        finally:
            conn.close()


def load_session(run_id: str) -> dict[str, Any] | None:
    """Load one session from SQLite. Returns None if not found."""
    with _LOCK:
        conn = _connect()
        try:
            cur = conn.execute(
                "SELECT payload FROM sessions WHERE run_id = ?", (run_id,)
            )
            row = cur.fetchone()
            if row is None:
                return None
            return json.loads(row[0])
        finally:
            conn.close()


def load_all_sessions() -> dict[str, dict[str, Any]]:
    """Load every persisted session (used at startup)."""
    sessions: dict[str, dict[str, Any]] = {}
    with _LOCK:
        conn = _connect()
        try:
            cur = conn.execute("SELECT run_id, payload FROM sessions")
            for run_id, payload in cur.fetchall():
                try:
                    sessions[run_id] = json.loads(payload)
                except json.JSONDecodeError:
                    continue
        finally:
            conn.close()
    return sessions


def delete_session(run_id: str) -> None:
    """Remove one session from SQLite."""
    with _LOCK:
        conn = _connect()
        try:
            conn.execute("DELETE FROM sessions WHERE run_id = ?", (run_id,))
            conn.commit()
        finally:
            conn.close()


def prune_sessions(max_age_seconds: int = 86400 * 7) -> int:
    """Remove sessions older than max_age_seconds. Returns count removed."""
    cutoff = time.time() - max_age_seconds
    with _LOCK:
        conn = _connect()
        try:
            cur = conn.execute(
                "DELETE FROM sessions WHERE updated_at < ?", (cutoff,)
            )
            conn.commit()
            return cur.rowcount
        finally:
            conn.close()