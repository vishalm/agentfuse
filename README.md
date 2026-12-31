# AgentFuse

**AgentFuse is a zero-dependency proxy that sits between your AI agent and the OpenAI or Anthropic API. It strips PII before prompts leave your network, kills runaway agent runs (too much spend or a repeated tool call), holds risky tool calls until a human approves, and writes a tamper-evident receipt of every call.** You turn it on by changing one base URL.

```
your agent  ->  AgentFuse (sanitize, budget, loop, approve, receipt)  ->  OpenAI / Anthropic
```

## Quick start

```bash
docker compose up -d            # or: python agentfuse.py   (Python 3.11+, nothing to install)
```

Then point your SDK at it:

```python
from openai import OpenAI
client = OpenAI(base_url="http://localhost:8787/v1")

from anthropic import Anthropic
client = Anthropic(base_url="http://localhost:8787")
```

Your provider API key goes through unchanged. AgentFuse never stores it.

To give each agent task its own budget, send `X-AgentFuse-Run: <task-id>` (for example with `default_headers=` on the client). Without it, calls that share the same model, system prompt and first message count as one run.

## What it does

| Feature | Behaviour |
|---|---|
| PII sanitizer | Emails, card numbers (Luhn-checked), IBANs (mod-97 checked), Emirates IDs, US SSNs, international phone numbers, IPv4 addresses, API keys and JWTs become `[EMAIL_1]`, `[CARD_1]` and so on before the request leaves. Non-streaming replies get the real values put back, so tool calls still reach the right address. |
| Budget kill-switch | Every call is priced from the provider's reported usage. Once a run passes `AGENTFUSE_MAX_USD_PER_RUN`, its next call gets `403 budget`. Unknown models are priced high, not free. |
| Loop kill-switch | If the same tool is called with the same arguments `AGENTFUSE_LOOP_LIMIT` times in one conversation, the call is blocked with `403 loop` and the run stays stopped. |
| Approval gate | When the model calls a tool listed in `AGENTFUSE_GATED_TOOLS`, the response is held. A link goes to the log and, if set, to your Slack or Teams webhook. Approve and the agent continues; deny or time out and it gets `403 approval_denied` / `approval_expired`. Opening the link never approves anything; approving takes a button press. |
| Receipts | Every call (sanitized request, response, cost, decision) is appended to a SHA-256 hash chain in SQLite. Edited or deleted rows show up as `intact: false`. |

Blocked calls return HTTP 403 with `{"type":"error","error":{"type":"agentfuse_blocked","code":"budget|loop|approval_denied|approval_expired","message":...}}`. Both SDKs raise this as an error and do not retry it.

## Configuration

Every setting is optional. See `.env.example`.

| Variable | Default | Meaning |
|---|---|---|
| `AGENTFUSE_MAX_USD_PER_RUN` | `5` | Spend cap per run, USD |
| `AGENTFUSE_LOOP_LIMIT` | `3` | Identical tool calls allowed before the run is stopped |
| `AGENTFUSE_GATED_TOOLS` | empty | Comma list, e.g. `send_email,issue_refund,delete_row` |
| `AGENTFUSE_APPROVAL_TIMEOUT` | `300` | Seconds to wait for a human, then deny |
| `AGENTFUSE_WEBHOOK_URL` | empty | Slack or Teams incoming webhook. Only the run id, tool names and link are sent, never arguments. |
| `AGENTFUSE_PUBLIC_URL` | `http://localhost:8787` | Base URL used in approval links |
| `AGENTFUSE_ADMIN_TOKEN` | empty | Bearer token for receipts and stats. If empty, those endpoints are off. |
| `AGENTFUSE_SANITIZE` | `on` | Set `off` to send prompts as they are (a warning is logged) |
| `AGENTFUSE_OPENAI_URL` | `https://api.openai.com` | Any OpenAI-compatible upstream (OpenRouter, vLLM, Ollama) |
| `AGENTFUSE_ANTHROPIC_URL` | `https://api.anthropic.com` | Upstream for `/v1/messages*` |
| `AGENTFUSE_PRICES` | built in | JSON, `{"model-prefix": [input_usd_per_1M, output_usd_per_1M]}` |
| `AGENTFUSE_DB` | `agentfuse.db` | SQLite path (`/data/agentfuse.db` in the container) |
| `HOST`, `PORT` | `127.0.0.1`, `8787` | Listen address |

## Dashboard

Open `http://localhost:8787/agentfuse/dashboard` and sign in with `AGENTFUSE_ADMIN_TOKEN`. It shows spend, estimated savings, blocked calls and whether the receipt log is intact, lists runs with their status, lets you approve or deny waiting tool calls, and opens any run's receipt. It refreshes every 4 seconds. The token is kept only for the browser tab (`sessionStorage`).

## Admin endpoints

```bash
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" localhost:8787/agentfuse/stats
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" localhost:8787/agentfuse/runs
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" localhost:8787/agentfuse/approvals
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" localhost:8787/agentfuse/runs/<run>/receipt
```

`GET /health` is open for health checks.

## Known limits

- Streaming replies are metered and loop-checked, but placeholders are not swapped back in streams (a placeholder can be split across chunks). Turn off streaming for calls whose output must carry the real PII.
- A streamed loop is caught on the next call, not mid-stream. A streamed call that might use a gated tool is buffered in full so it can be held.
- The budget is checked before each call, so one call can overshoot the cap by its own cost.
- Pattern-based PII detection: names and street addresses are not detected.
- One process, one SQLite file. Fine for one team; move spend tracking to Postgres or Redis if you need many replicas.

## Development

```bash
python -m unittest -v              # 38 end-to-end tests against a fake upstream, no network
docker compose --profile dev up    # source bind-mounted; restart the container to pick up edits
```

Last reviewed: 2026-12-31.
