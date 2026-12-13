# AgentGuard Quickstart

Five minutes from a fresh clone to one blocked call and one allowed call.

## 1. Run the server

```bash
cd agentguard
python3 -m venv .venv
source .venv/bin/activate          # Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
export AGENTGUARD_ADMIN_TOKEN=pick-a-long-random-string
uvicorn main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000/ for the demo UI and http://127.0.0.1:8000/developers
for the developer page.

`AGENTGUARD_ADMIN_TOKEN` is your own secret. Set it in the shell, not in a file
you commit. If it is unset, key creation answers 503 instead of running open.

## 2. Mint a key

```bash
curl -s http://127.0.0.1:8000/api/v1/keys \
  -H "X-Admin-Token: $AGENTGUARD_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"label": "my agent"}'
```

The answer contains the full `key` one time. Copy it; only a SHA-256 hash is
stored.

```bash
export AGENTGUARD_KEY=ag_paste_the_key_here
```

## 3. Send a blocked call

```bash
curl -s http://127.0.0.1:8000/api/v1/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $AGENTGUARD_KEY" \
  -d '{"tool": "delete_ticket", "arguments": {"ticket_id": "TICKET-101"}, "context": "Summarize support emails."}'
```

Expect `"allowed": false`, a `reason`, a `matched_rule` such as
`denied_tool`, `"risk": "high"` and an `event_id`.

## 4. Send an allowed call

```bash
curl -s http://127.0.0.1:8000/api/v1/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $AGENTGUARD_KEY" \
  -d '{"tool": "read_emails", "arguments": {}, "context": "Summarize support emails."}'
```

Expect `"allowed": true`, `"risk": "low"` and `"matched_rule": "none"`.

## 5. Read your usage and audit trail

```bash
curl -s http://127.0.0.1:8000/api/v1/usage -H "X-API-Key: $AGENTGUARD_KEY"
curl -s http://127.0.0.1:8000/api/v1/events -H "X-API-Key: $AGENTGUARD_KEY"
```

`/usage` shows calls used and left. `/events` shows your last 50 checks, newest
first, from the forensic log on disk.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `AGENTGUARD_ADMIN_TOKEN` | none | Secret for minting and revoking keys. Unset: 503. |
| `AGENTGUARD_FREE_LIMIT` | `1000` | Checks per key. Over the limit: 429. |
| `AGENTGUARD_DB` | `agentguard.db` | Key database file. Git-ignored. |

Reply codes: 200 check done, 201 key minted, 400 bad body, 401 missing or bad
key, 429 limit reached, 503 admin secret not set.
