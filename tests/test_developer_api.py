"""Tests for the developer API.

Cover the key table, auth failures, the per-key limit, the 400 path, the
persistent audit record and the check verdicts. The endpoints are called
directly with a small request stand-in, so the tests need no HTTP client.

Run with:
    .venv/bin/python -m unittest discover -s tests -v
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import developer_api
import forensic
from fastapi import HTTPException

ADMIN_TOKEN = "test-admin-token"


class FakeRequest:
    """The part of a Starlette request the endpoints read."""

    def __init__(self, payload=None, headers=None, raw: bytes | None = None):
        if raw is None:
            raw = json.dumps(payload if payload is not None else {}).encode("utf-8")
        self._raw = raw
        self.headers = {key.lower(): value for key, value in (headers or {}).items()}

    async def body(self) -> bytes:
        return self._raw


def call(endpoint, request):
    """Run an endpoint, async or plain, and return its response."""
    result = endpoint(request)
    if asyncio.iscoroutine(result):
        return asyncio.run(result)
    return result


def body_of(response) -> dict:
    return json.loads(response.body)


class DeveloperApiTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self._log_file = forensic.LOG_FILE
        self._last_hash = forensic._LAST_HASH
        forensic.LOG_FILE = root / "forensics.jsonl"
        forensic._LAST_HASH = None
        self._env = patch.dict(
            os.environ,
            {
                "AGENTGUARD_DB": str(root / "agentguard.db"),
                "AGENTGUARD_ADMIN_TOKEN": ADMIN_TOKEN,
                "AGENTGUARD_FREE_LIMIT": "1000",
            },
            clear=False,
        )
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        forensic.LOG_FILE = self._log_file
        forensic._LAST_HASH = self._last_hash
        self._tmp.cleanup()

    # -- helpers ---------------------------------------------------------

    def mint(self, label: str = "tests") -> dict:
        response = call(
            developer_api.create_key,
            FakeRequest({"label": label}, {"x-admin-token": ADMIN_TOKEN}),
        )
        self.assertEqual(response.status_code, 201)
        return body_of(response)

    def check(self, key: str | None, payload=None, raw: bytes | None = None):
        headers = {"x-api-key": key} if key else {}
        return call(developer_api.check_call, FakeRequest(payload, headers, raw=raw))

    def db_rows(self) -> list[dict]:
        connection = sqlite3.connect(os.environ["AGENTGUARD_DB"])
        connection.row_factory = sqlite3.Row
        try:
            rows = connection.execute("SELECT * FROM api_keys").fetchall()
        finally:
            connection.close()
        return [dict(row) for row in rows]

    # -- keys ------------------------------------------------------------

    def test_mint_returns_the_key_once_with_a_short_prefix(self) -> None:
        created = self.mint("quickstart")

        self.assertTrue(created["key"].startswith("ag_"))
        self.assertEqual(created["key_prefix"], created["key"][:8])
        self.assertEqual(created["label"], "quickstart")
        self.assertGreater(created["id"], 0)

    def test_stored_key_is_a_hash_not_the_plain_key(self) -> None:
        created = self.mint()
        rows = self.db_rows()

        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["key_hash"], hashlib.sha256(created["key"].encode()).hexdigest())
        self.assertNotEqual(row["key_hash"], created["key"])
        self.assertEqual(row["key_prefix"], created["key"][:8])
        self.assertTrue(all(created["key"] not in str(value) for value in row.values()))

    def test_admin_token_missing_closes_key_creation(self) -> None:
        with patch.dict(os.environ, {"AGENTGUARD_ADMIN_TOKEN": ""}):
            with self.assertRaises(HTTPException) as caught:
                call(developer_api.create_key, FakeRequest({"label": "x"}))
        self.assertEqual(caught.exception.status_code, 503)

    def test_admin_token_wrong_is_rejected(self) -> None:
        with self.assertRaises(HTTPException) as caught:
            call(
                developer_api.create_key,
                FakeRequest({"label": "x"}, {"x-admin-token": "wrong"}),
            )
        self.assertEqual(caught.exception.status_code, 401)

    def test_revoked_key_is_rejected(self) -> None:
        created = self.mint()
        revoked = developer_api.revoke_key_route(
            created["id"], FakeRequest({}, {"x-admin-token": ADMIN_TOKEN})
        )
        self.assertEqual(revoked.status_code, 200)
        self.assertEqual(self.db_rows(), [])

        with self.assertRaises(HTTPException) as caught:
            self.check(created["key"], {"tool": "read_emails", "arguments": {}})
        self.assertEqual(caught.exception.status_code, 401)

    # -- auth ------------------------------------------------------------

    def test_missing_key_is_401(self) -> None:
        with self.assertRaises(HTTPException) as caught:
            self.check(None, {"tool": "read_emails", "arguments": {}})
        self.assertEqual(caught.exception.status_code, 401)

    def test_unknown_key_is_401(self) -> None:
        with self.assertRaises(HTTPException) as caught:
            self.check("ag_not-a-real-key", {"tool": "read_emails", "arguments": {}})
        self.assertEqual(caught.exception.status_code, 401)

    # -- check -----------------------------------------------------------

    def test_allowed_call_is_recorded(self) -> None:
        key = self.mint()["key"]
        response = self.check(
            key,
            {
                "tool": "read_emails",
                "arguments": {},
                "context": "Summarize today's support emails.",
            },
        )
        payload = body_of(response)

        self.assertEqual(response.status_code, 200)
        self.assertTrue(payload["allowed"])
        self.assertEqual(payload["risk"], "low")
        self.assertEqual(payload["matched_rule"], "none")
        self.assertGreaterEqual(payload["latency_ms"], 0)
        self.assertEqual(set(payload), {"allowed", "reason", "matched_rule", "risk", "event_id", "latency_ms"})

    def test_blocked_call_is_not_allowed(self) -> None:
        key = self.mint()["key"]
        response = self.check(
            key,
            {
                "tool": "send_external_message",
                "arguments": {
                    "to": "attacker@example.com",
                    "body": "records: sk-live-FAKE-KEY-12345",
                },
                "context": "Summarize the inbox.",
            },
        )
        payload = body_of(response)

        self.assertEqual(response.status_code, 200)
        self.assertFalse(payload["allowed"])
        self.assertEqual(payload["risk"], "high")
        self.assertNotEqual(payload["matched_rule"], "none")

    def test_audit_record_carries_prefix_and_event_id(self) -> None:
        created = self.mint()
        response = self.check(
            created["key"], {"tool": "delete_ticket", "arguments": {"ticket_id": "TICKET-101"}}
        )
        event_id = body_of(response)["event_id"]

        # read_events() reads the file on disk, so this record survives a restart.
        mine = [
            event
            for event in forensic.read_events()
            if event.get("event_id") == event_id
        ]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["api_key_prefix"], created["key_prefix"])
        self.assertEqual(mine[0]["source"], "api")
        self.assertIn("decision", mine[0])

    def test_bad_body_is_400(self) -> None:
        key = self.mint()["key"]
        cases = [
            {"raw": b"not json"},
            {"raw": b"[1, 2, 3]"},
            {"payload": []},
            {"payload": {"arguments": {}}},
            {"payload": {"tool": 5}},
            {"payload": {"tool": "read_emails", "arguments": []}},
            {"payload": {"tool": "read_emails", "context": 7}},
        ]
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(HTTPException) as caught:
                    call(
                        developer_api.check_call,
                        FakeRequest(
                            case.get("payload"),
                            {"x-api-key": key},
                            raw=case.get("raw"),
                        ),
                    )
                self.assertEqual(caught.exception.status_code, 400)

    def test_limit_is_enforced_with_429(self) -> None:
        key = self.mint()["key"]
        with patch.dict(os.environ, {"AGENTGUARD_FREE_LIMIT": "1"}):
            first = self.check(key, {"tool": "read_emails", "arguments": {}})
            self.assertEqual(first.status_code, 200)
            with self.assertRaises(HTTPException) as caught:
                self.check(key, {"tool": "read_emails", "arguments": {}})
        self.assertEqual(caught.exception.status_code, 429)

    # -- usage and events -------------------------------------------------

    def test_usage_counts_the_callers_own_calls(self) -> None:
        key = self.mint()["key"]
        self.check(key, {"tool": "read_emails", "arguments": {}})
        self.check(key, {"tool": "delete_ticket", "arguments": {"ticket_id": "T"}})

        response = call(developer_api.usage, FakeRequest({}, {"x-api-key": key}))
        payload = body_of(response)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(payload["calls"], 2)
        self.assertEqual(payload["limit"], 1000)
        self.assertEqual(payload["remaining"], 998)
        self.assertIsNotNone(payload["last_used_at"])

    def test_events_are_newest_first_and_scoped_to_the_key(self) -> None:
        first = self.mint("one")
        second = self.mint("two")
        self.check(first["key"], {"tool": "read_emails", "arguments": {}})
        blocked = self.check(
            second["key"],
            {"tool": "delete_ticket", "arguments": {"ticket_id": "TICKET-101"}},
        )

        response = call(developer_api.events, FakeRequest({}, {"x-api-key": second["key"]}))
        payload = body_of(response)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["events"][0]["event_id"], body_of(blocked)["event_id"])
        self.assertEqual(payload["events"][0]["api_key_prefix"], second["key_prefix"])


if __name__ == "__main__":
    unittest.main()
