<div align="center">

# AgentFuse

**Stop your AI agents from leaking customer data, burning $500 in a loop, or issuing a refund nobody approved.**

One base URL change. One Python file. Zero dependencies.

[![CI](https://github.com/vishalm/agentfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/vishalm/agentfuse/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](agentfuse.py)
[![Docker](https://img.shields.io/badge/docker-ghcr.io%2Fvishalm%2Fagentfuse-2496ED.svg)](https://github.com/vishalm/agentfuse/pkgs/container/agentfuse)

[Website](https://vishalm.github.io/agentfuse/) · [25-second video (16:9)](docs/brag-desktop.mp4) · [Vertical video (9:16)](docs/brag-mobile.mp4)

[![Watch AgentFuse in 25 seconds](docs/brag-desktop.jpg)](https://vishalm.github.io/agentfuse/)

![AgentFuse demo: PII masked, budget and loop runs stopped, refund held for a human](docs/demo-terminal.gif)

</div>

## What is AgentFuse?

AgentFuse is an open-source proxy that sits between your AI agent and the OpenAI or Anthropic API. It does four things on every call:

1. **Masks personal data** (emails, card numbers, IBANs, phone numbers, national IDs, API keys) before the prompt leaves your network, and puts the real values back in the reply.
2. **Kills runaway runs** that pass a dollar budget or repeat the same tool call.
3. **Holds risky tool calls** (refunds, emails, deletes) until a human clicks Approve.
4. **Writes a tamper-evident receipt** of every call for audits.

You do not change your agent code. You change its base URL.

```diff
- client = OpenAI()
+ client = OpenAI(base_url="http://localhost:8787/v1")
```

## Try it in 30 seconds, no API key

```bash
git clone https://github.com/vishalm/agentfuse && cd agentfuse
docker compose -f demo/compose.yaml run --rm agent
```

Four badly behaved agents run against a fake model provider. Open [http://localhost:8787/agentfuse/dashboard](http://localhost:8787/agentfuse/dashboard) (token `demo`) and approve or deny the refund yourself.

![AgentFuse dashboard updating live as runs are blocked and a refund is approved](docs/demo-dashboard.gif)

## Why

Agents are being shipped to production faster than the guardrails around them:

- A loop that calls the same tool forever costs real money before anyone notices.
- Support transcripts full of customer emails and card numbers get pasted straight into third-party model APIs.
- "The agent decided to issue the refund" is not an answer your auditor or your CFO will accept.

Big governance platforms solve this for big companies. AgentFuse solves it for a team that wants protection today, in 15 minutes, without a sales call.

## Install

**Docker (recommended)**

```bash
docker run -d -p 8787:8787 -v agentfuse:/data \
  -e AGENTFUSE_ADMIN_TOKEN=$(openssl rand -hex 24) \
  -e AGENTFUSE_GATED_TOOLS=send_email,issue_refund \
  ghcr.io/vishalm/agentfuse:latest
```

**Docker Compose**

```bash
git clone https://github.com/vishalm/agentfuse && cd agentfuse
cp .env.example .env    # optional
docker compose up -d
```

**Plain Python** (3.11+, nothing to install)

```bash
curl -O https://raw.githubusercontent.com/vishalm/agentfuse/main/agentfuse.py
curl -O https://raw.githubusercontent.com/vishalm/agentfuse/main/dashboard.html
python agentfuse.py
```

## Use it with your framework

Your provider API key goes through unchanged and is never stored. Add `X-AgentFuse-Run` to give each task its own budget.

<details open>
<summary><b>OpenAI SDK</b></summary>

```python
from openai import OpenAI
client = OpenAI(base_url="http://localhost:8787/v1",
                default_headers={"X-AgentFuse-Run": "ticket-4812"})
```
</details>

<details>
<summary><b>Anthropic SDK</b></summary>

```python
from anthropic import Anthropic
client = Anthropic(base_url="http://localhost:8787",
                   default_headers={"X-AgentFuse-Run": "ticket-4812"})
```
</details>

<details>
<summary><b>LangChain</b></summary>

```python
from langchain_openai import ChatOpenAI
llm = ChatOpenAI(model="gpt-4o", base_url="http://localhost:8787/v1",
                 default_headers={"X-AgentFuse-Run": "ticket-4812"})
```
</details>

<details>
<summary><b>CrewAI</b></summary>

```python
from crewai import LLM
llm = LLM(model="gpt-4o", base_url="http://localhost:8787/v1")
```
</details>

<details>
<summary><b>Vercel AI SDK (TypeScript)</b></summary>

```ts
import { createOpenAI } from "@ai-sdk/openai";
const openai = createOpenAI({ baseURL: "http://localhost:8787/v1",
                              headers: { "X-AgentFuse-Run": "ticket-4812" } });
```
</details>

<details>
<summary><b>Any OpenAI-compatible tool</b></summary>

```bash
export OPENAI_BASE_URL=http://localhost:8787/v1
export ANTHROPIC_BASE_URL=http://localhost:8787
```
Point `AGENTFUSE_OPENAI_URL` at OpenRouter, vLLM, Ollama or any other OpenAI-compatible server.
</details>

## How it works

```mermaid
flowchart LR
    A[Your agent] -->|one base URL| F
    subgraph F[AgentFuse]
        direction TB
        S[1 Mask PII] --> K[2 Budget and loop check]
        K --> P[3 Forward]
        P --> G{4 Gated tool?}
        G -->|yes| H[Wait for human]
        G -->|no| R[5 Restore PII and write receipt]
        H -->|approved| R
    end
    P <-->|placeholders only| U[OpenAI / Anthropic]
    H -.->|link| W[Slack, Teams or dashboard]
    R --> A
```

| Guard | What happens |
|---|---|
| **PII sanitizer** | Emails, cards (Luhn-checked), IBANs (mod-97 checked), Emirates IDs, US SSNs, phone numbers, IPv4 addresses, API keys and JWTs become `[EMAIL_1]`, `[CARD_1]` and so on. The same value always gets the same placeholder, so the model can still reason about it. Signed thinking blocks and images are never touched. |
| **Budget kill-switch** | Each call is priced from the usage the provider reports. Once a run passes `AGENTFUSE_MAX_USD_PER_RUN`, its next call gets `403 budget`. Unknown models are priced high, never free. If a provider reports no usage, the cost is estimated. |
| **Loop kill-switch** | The same tool with the same arguments `AGENTFUSE_LOOP_LIMIT` times in one conversation gets `403 loop`. Argument key order does not matter. |
| **Approval gate** | Calls to tools in `AGENTFUSE_GATED_TOOLS` are held. Approve or deny in the dashboard or from a Slack or Teams link. No answer before the timeout means deny. Opening a link never approves; a button press does. |
| **Receipts** | Every call (sanitized request, response, cost, decision) goes into a SHA-256 hash chain in SQLite. An edited or deleted row shows up as `intact: false`. |

Blocked calls return HTTP 403, which neither SDK retries:

```json
{"type": "error", "error": {"type": "agentfuse_blocked", "code": "loop",
 "message": "tool call web_search repeated 3 times with identical arguments"}}
```

```python
try:
    client.chat.completions.create(...)
except openai.PermissionDeniedError as e:
    log.warning("AgentFuse stopped the run: %s", e)
```

## Configuration

Every setting is optional. See [`.env.example`](.env.example).

| Variable | Default | Meaning |
|---|---|---|
| `AGENTFUSE_MAX_USD_PER_RUN` | `5` | Spend cap per run, USD |
| `AGENTFUSE_LOOP_LIMIT` | `3` | Identical tool calls allowed before the run is stopped |
| `AGENTFUSE_GATED_TOOLS` | empty | Comma list, e.g. `send_email,issue_refund,delete_row` |
| `AGENTFUSE_APPROVAL_TIMEOUT` | `300` | Seconds to wait for a human, then deny |
| `AGENTFUSE_WEBHOOK_URL` | empty | Slack or Teams incoming webhook. Only the run id, tool names and link are sent, never arguments. |
| `AGENTFUSE_PUBLIC_URL` | `http://localhost:8787` | Base URL used in approval links |
| `AGENTFUSE_ADMIN_TOKEN` | empty | Token for the dashboard and admin API. Empty means they are off. |
| `AGENTFUSE_SANITIZE` | `on` | `off` sends prompts as they are (a warning is logged) |
| `AGENTFUSE_OPENAI_URL` | `https://api.openai.com` | Any OpenAI-compatible upstream |
| `AGENTFUSE_ANTHROPIC_URL` | `https://api.anthropic.com` | Upstream for `/v1/messages*` |
| `AGENTFUSE_PRICES` | built in | JSON, `{"model-prefix": [input_usd_per_1M, output_usd_per_1M]}` |
| `AGENTFUSE_DB` | `agentfuse.db` | SQLite path (`/data/agentfuse.db` in the container) |
| `HOST`, `PORT` | `127.0.0.1`, `8787` | Listen address |

## Dashboard and admin API

The dashboard lives at `/agentfuse/dashboard`. Sign in with `AGENTFUSE_ADMIN_TOKEN`. It shows spend, estimated savings, blocked calls, receipt integrity, every run, pending approvals with Approve and Deny buttons, and each run's receipt.

```bash
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" localhost:8787/agentfuse/stats
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" localhost:8787/agentfuse/runs
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" localhost:8787/agentfuse/approvals
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" localhost:8787/agentfuse/runs/<run>/receipt
```

`GET /health` is open for health checks.

## FAQ

**Does AgentFuse see or store my OpenAI or Anthropic API key?**
It forwards your `Authorization` or `x-api-key` header to the provider and never writes it to disk or logs.

**How much latency does it add?**
About 3 ms per call on a laptop (Docker on macOS, SQLite write included), measured against a local fake provider. Model calls take hundreds of milliseconds to seconds, so this is noise.

**Does it work with streaming?**
Yes. Streams are passed through live and metered. A stream that might call a gated tool is buffered so it can be held for approval. Placeholders are not swapped back inside streams; see Known limits.

**Does any data leave my network?**
Only the sanitized request to the provider you already use, plus the approval webhook if you set one (run id, tool names and link only). There is no telemetry.

**Which providers are supported?**
OpenAI (Chat Completions and Responses), Anthropic (Messages), and any OpenAI-compatible server. Bedrock and Gemini native APIs are on the roadmap.

**Is this a replacement for an LLM gateway?**
No. It does not do routing, caching or fallbacks. It does one job, guarding agent runs, and can sit in front of a gateway.

## Known limits

- Placeholders are not restored inside streamed replies, because one can be split across chunks. Turn off streaming for calls whose output must carry the real PII.
- A streamed loop is caught on the next call, not mid-stream.
- The budget is checked before each call, so one call can overshoot the cap by its own cost.
- Detection is pattern-based: personal names and street addresses are not detected.
- One process, one SQLite file. Fine for a team; move spend tracking to Postgres or Redis for many replicas.

## Roadmap

- [ ] Amazon Bedrock and Google Gemini native APIs
- [ ] Opt-in name and address detection
- [ ] Postgres or Redis backend for multi-replica deployments
- [ ] PDF export of receipts for audits
- [ ] Approval links over WhatsApp and email
- [ ] OpenTelemetry spans for every decision

Want one of these sooner? [Open an issue](https://github.com/vishalm/agentfuse/issues/new/choose) or send a PR.

## Development

```bash
python site/build.py               # website into site/dist (copy lives in site/content.en.json)
python -m unittest -v              # 38 end-to-end tests against a fake upstream, no network
docker compose --profile dev up    # source bind-mounted; restart the container to pick up edits
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Found a security issue? See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). If AgentFuse saved you money or an incident, a star helps other teams find it.

Last reviewed: 2026-12-31.
