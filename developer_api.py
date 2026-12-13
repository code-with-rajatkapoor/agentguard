"""Developer API for AgentGuard.

An outside agent can ask AgentGuard to inspect one proposed tool call:

    POST /api/v1/check  {"tool": "...", "arguments": {...}, "context": "..."}

The verdict comes from the same engine the demo uses, ``guard.inspect_tool_call``.
This module adds only the things an outside caller needs: API keys, auth,
per-key usage counts and limits, and a public response shape.

Keys live in one small SQLite database (stdlib ``sqlite3``). The table stores a
SHA-256 hash of each key and the first 8 characters for display. The key itself
is shown once, at creation, and is never stored or logged.

Environment:
    AGENTGUARD_ADMIN_TOKEN  secret needed to mint and revoke keys (no default)
    AGENTGUARD_DB           database file (default: agentguard.db, git-ignored)
    AGENTGUARD_FREE_LIMIT   checks per key (default: 1000)
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from forensic import read_events, record_event
from guard import inspect_tool_call
from policies import ALLOW_MAX_SCORE, APPROVAL_MAX_SCORE

BASE_DIR = Path(__file__).parent
DEFAULT_DB_PATH = BASE_DIR / "agentguard.db"

# Characters of a key that may be shown and stored in audit records.
KEY_PREFIX_SHOWN = 8
DEFAULT_FREE_LIMIT = 1000
EVENTS_SHOWN = 50
MAX_LABEL_LENGTH = 80

SCHEMA = """
CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    calls INTEGER NOT NULL DEFAULT 0
)
"""

router = APIRouter(prefix="/api/v1")


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def database_path() -> Path:
    """Path of the key database; AGENTGUARD_DB may point somewhere else."""
    raw = (os.getenv("AGENTGUARD_DB") or "").strip()
    return Path(raw).expanduser() if raw else DEFAULT_DB_PATH


def _connect() -> sqlite3.Connection:
    path = database_path()
    if str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute(SCHEMA)
    connection.commit()
    return connection


def hash_key(key: str) -> str:
    """SHA-256 of a key. Only this value is stored."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def free_limit() -> int:
    """Checks allowed per key. A bad or missing value means the default."""
    raw = (os.getenv("AGENTGUARD_FREE_LIMIT") or "").strip()
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_FREE_LIMIT
    return value if value > 0 else DEFAULT_FREE_LIMIT


def mint_key(label: str) -> dict[str, Any]:
    """Create a key and return it once, together with its row id."""
    key = "ag_" + secrets.token_hex(24)
    prefix = key[:KEY_PREFIX_SHOWN]
    created = _now()
    connection = _connect()
    try:
        cursor = connection.execute(
            "INSERT INTO api_keys (key_prefix, key_hash, label, created_at, calls)"
            " VALUES (?, ?, ?, ?, 0)",
            (prefix, hash_key(key), label, created),
        )
        connection.commit()
        key_id = cursor.lastrowid
    finally:
        connection.close()
    return {
        "id": key_id,
        "key": key,
        "key_prefix": prefix,
        "label": label,
        "created_at": created,
    }


def revoke_key(key_id: int) -> bool:
    """Delete a key. False when no row has that id."""
    connection = _connect()
    try:
        cursor = connection.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))
        connection.commit()
        return cursor.rowcount > 0
    finally:
        connection.close()


def lookup_key(key: str) -> dict[str, Any] | None:
    connection = _connect()
    try:
        row = connection.execute(
            "SELECT * FROM api_keys WHERE key_hash = ?", (hash_key(key),)
        ).fetchone()
    finally:
        connection.close()
    return dict(row) if row is not None else None


def read_key(key_id: int) -> dict[str, Any] | None:
    connection = _connect()
    try:
        row = connection.execute(
            "SELECT * FROM api_keys WHERE id = ?", (key_id,)
        ).fetchone()
    finally:
        connection.close()
    return dict(row) if row is not None else None


def consume_call(key_id: int, limit: int) -> bool:
    """Reserve one call for a key. False when the key is at its limit.

    The limit check and the counter increment are one UPDATE, so two requests
    that arrive together cannot both pass the last free call.
    """
    connection = _connect()
    try:
        cursor = connection.execute(
            "UPDATE api_keys SET calls = calls + 1, last_used_at = ?"
            " WHERE id = ? AND calls < ?",
            (_now(), key_id, limit),
        )
        connection.commit()
        return cursor.rowcount > 0
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# Request helpers
# ---------------------------------------------------------------------------

def _header(request: Request, name: str) -> str:
    return str(request.headers.get(name, "") or "").strip()


def _bearer(request: Request) -> str:
    value = _header(request, "authorization")
    if value.lower().startswith("bearer "):
        return value[7:].strip()
    return ""


def _presented_key(request: Request) -> str:
    return _header(request, "x-api-key") or _bearer(request)


def _presented_admin(request: Request) -> str:
    return _header(request, "x-admin-token") or _bearer(request)


def _require_admin(request: Request) -> None:
    """Mint and revoke are closed unless the server sets an admin secret."""
    expected = (os.getenv("AGENTGUARD_ADMIN_TOKEN") or "").strip()
    if not expected:
        raise HTTPException(
            status_code=503,
            detail=(
                "Key management is disabled: AGENTGUARD_ADMIN_TOKEN is not set on "
                "this server. Set it, restart the server, then retry."
            ),
        )
    if not secrets.compare_digest(_presented_admin(request), expected):
        raise HTTPException(status_code=401, detail="Admin token missing or invalid.")


def _require_key(request: Request) -> dict[str, Any]:
    presented = _presented_key(request)
    if not presented:
        raise HTTPException(
            status_code=401,
            detail=(
                "API key missing. Send it as X-API-Key: <key> or as "
                "Authorization: Bearer <key>."
            ),
        )
    row = lookup_key(presented)
    if row is None:
        raise HTTPException(
            status_code=401, detail="API key not recognised (wrong or revoked)."
        )
    return row


async def _json_body(request: Request) -> dict[str, Any]:
    """Read a JSON object from the body, or answer 400."""
    raw = await request.body()
    if not raw:
        raise HTTPException(status_code=400, detail="Body is empty. Send a JSON object.")
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Body is not valid JSON.")
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Body must be a JSON object.")
    return data


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@router.post("/keys")
async def create_key(request: Request) -> JSONResponse:
    """Mint one API key. Admin secret required; the key is shown only here."""
    _require_admin(request)
    payload = await _json_body(request)
    label = payload.get("label", "developer")
    if not isinstance(label, str) or len(label) > MAX_LABEL_LENGTH:
        raise HTTPException(
            status_code=400,
            detail=f"label must be a string of at most {MAX_LABEL_LENGTH} characters.",
        )
    return JSONResponse(status_code=201, content=mint_key(label.strip() or "developer"))


@router.delete("/keys/{key_id}")
def revoke_key_route(key_id: int, request: Request) -> JSONResponse:
    """Revoke one key by row id. Admin secret required."""
    _require_admin(request)
    if not revoke_key(key_id):
        raise HTTPException(status_code=404, detail="No key with that id.")
    return JSONResponse(content={"revoked": True, "id": key_id})


@router.post("/check")
async def check_call(request: Request) -> JSONResponse:
    """Inspect one proposed tool call and record the decision."""
    key = _require_key(request)
    payload = await _json_body(request)

    tool = payload.get("tool")
    arguments = payload.get("arguments", {})
    context_text = payload.get("context", "")
    if not isinstance(tool, str) or not tool.strip():
        raise HTTPException(status_code=400, detail="tool must be a non-empty string.")
    if not isinstance(arguments, dict):
        raise HTTPException(status_code=400, detail="arguments must be a JSON object.")
    if not isinstance(context_text, str):
        raise HTTPException(status_code=400, detail="context must be a string when present.")

    limit = free_limit()
    if not consume_call(key["id"], limit):
        raise HTTPException(
            status_code=429,
            detail=(
                f"Call limit reached: {limit} checks per key. Mint another key or "
                "raise AGENTGUARD_FREE_LIMIT on the server."
            ),
        )

    started = time.perf_counter()
    try:
        decision = inspect_tool_call(
            tool.strip(),
            arguments,
            {
                "run_id": "api-" + uuid.uuid4().hex,
                "agent_name": "api-caller",
                "user_task": context_text,
                "untrusted_content_seen": [],
                "tool_history": [],
            },
        )
    except Exception:  # noqa: BLE001 - input must never end as an unhandled error
        raise HTTPException(
            status_code=400, detail="The check could not process this input."
        )

    event = dict(decision.forensic_event)
    event["api_key_prefix"] = key["key_prefix"]
    event["api_key_id"] = key["id"]
    event["source"] = "api"
    # Persistent audit record: survives a restart, tagged with the key prefix.
    record_event(event)

    latency_ms = round((time.perf_counter() - started) * 1000, 2)
    score = decision.risk_score
    if score <= ALLOW_MAX_SCORE:
        risk = "low"
    elif score <= APPROVAL_MAX_SCORE:
        risk = "medium"
    else:
        risk = "high"

    return JSONResponse(
        content={
            "allowed": decision.decision == "ALLOW",
            "reason": "; ".join(decision.reasons) or "No policy violations detected.",
            "matched_rule": decision.matched_rules[0] if decision.matched_rules else "none",
            "risk": risk,
            "event_id": event["event_id"],
            "latency_ms": latency_ms,
        }
    )


@router.get("/usage")
def usage(request: Request) -> JSONResponse:
    """Counts for the caller's own key."""
    key = _require_key(request)
    row = read_key(key["id"]) or key
    limit = free_limit()
    calls = int(row.get("calls") or 0)
    return JSONResponse(
        content={
            "key_prefix": key["key_prefix"],
            "label": key["label"],
            "calls": calls,
            "limit": limit,
            "remaining": max(0, limit - calls),
            "created_at": key["created_at"],
            "last_used_at": row.get("last_used_at"),
        }
    )


@router.get("/events")
def events(request: Request) -> JSONResponse:
    """The caller's own audit records, newest first, at most 50."""
    key = _require_key(request)
    mine = [
        event
        for event in read_events()
        if event.get("api_key_id") == key["id"]
        or (
            event.get("api_key_id") is None
            and event.get("api_key_prefix") == key["key_prefix"]
        )
    ]
    newest = list(reversed(mine))[:EVENTS_SHOWN]
    return JSONResponse(
        content={"key_prefix": key["key_prefix"], "count": len(newest), "events": newest}
    )
