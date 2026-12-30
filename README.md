# AgentGuard

[![Tests](https://github.com/code-with-rajatkapoor/agentguard/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/code-with-rajatkapoor/agentguard/actions/workflows/tests.yml)

**A runtime firewall for AI agents.** AgentGuard evaluates proposed tool calls before execution, applies allow/deny/approval policies, and records decisions for review.

> **Status:** Demo and teaching project. Tools are simulated; risk detection is heuristic, not a production security guarantee.

## Try it locally

Requirements: Python 3.10 or newer.

```bash
git clone https://github.com/code-with-rajatkapoor/agentguard.git
cd agentguard
python -m venv .venv
source .venv/bin/activate                 # Windows: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
cp .env.example .env                      # Optional: configure an AI provider
uvicorn main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000/>. The dashboard includes deterministic safe and attack scenarios; an external model is optional. See [QUICKSTART.md](QUICKSTART.md) for the developer API walkthrough.

## How it works

1. An agent proposes a tool call with arguments and context.
2. The policy engine calculates a heuristic risk score and returns `ALLOW`, `REQUIRE_APPROVAL`, or `BLOCK`.
3. Allowed demo tools run; approval-required calls pause for a human decision; blocked calls are not executed.
4. Decisions are recorded in a local JSONL forensic log.

The demo also exposes an optional developer API at `/api/v1/check`. API keys are created with a server-side admin token; see the developer quickstart before exposing the service.

## Tests

```bash
python -m pip install pytest
python -m pytest tests/ -q
```

GitHub Actions runs the test suite on pushes and pull requests to `main`.

## Security notes

- Bind the demo to loopback for local use; demo routes do not require authentication.
- The simulated tools do not connect to email, ticketing, or payment services.
- Detection uses patterns and heuristics; it can miss paraphrased or novel attacks.
- Do not treat a risk score or verdict as a production security boundary.

## Project docs

- [Quickstart](QUICKSTART.md) — API key setup and first allowed/blocked calls
- [Product requirements](PRD.md)
- [Technical design](TRD.md)
- [Deployment notes](RENDER_DEPLOYMENT.md)
