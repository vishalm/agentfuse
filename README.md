<div align="center">

# AgentFuse

**Stop your AI agents from leaking customer data, burning $500 in a loop, or issuing a refund nobody approved.**

One base URL change. One Python file. Zero dependencies.

[![CI](https://github.com/vishalm/agentfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/vishalm/agentfuse/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](agentfuse.py)
[![Docker](https://img.shields.io/badge/docker-ghcr.io%2Fvishalm%2Fagentfuse-2496ED.svg)](https://github.com/vishalm/agentfuse/pkgs/container/agentfuse)

[Website](https://vishalm.github.io/agentfuse/) · [One-minute film with narration (16:9)](docs/brag-desktop.mp4) · [Vertical video (9:16)](docs/brag-mobile.mp4)

[![Watch AgentFuse in one minute](docs/brag-desktop.jpg)](https://vishalm.github.io/agentfuse/)

![AgentFuse demo: PII masked, budget and loop runs stopped, refund held for a human](docs/demo-terminal.gif)

</div>

## What is AgentFuse?

AgentFuse is an open-source proxy that sits between your AI agent and the OpenAI or Anthropic API. It does four things on every call:

1. **Masks personal data** (emails, card numbers, bank details, phone numbers, national IDs, labelled names and addresses, passwords, API keys) before the prompt leaves your network, and puts the real values back in the reply.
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
<summary><b>Azure OpenAI</b></summary>

Set `AGENTFUSE_OPENAI_URL=https://<resource>.openai.azure.com`, then:

```python
from openai import OpenAI
client = OpenAI(base_url="http://localhost:8787/openai/v1", api_key=AZURE_OPENAI_API_KEY)
```
The older `/openai/deployments/<name>/...` paths work too (`AzureOpenAI(azure_endpoint="http://localhost:8787", ...)`). Calls are priced by deployment name. If yours is not a model name, add it to `AGENTFUSE_PRICES`, or it is priced high.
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
| **PII sanitizer** | Personal data and credentials become `[EMAIL_1]`, `[CARD_1]` and so on, and come back in the reply, streams included. The same value always gets the same placeholder, so the model can still reason about it. See [What the sanitizer catches](#what-the-sanitizer-catches). |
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

## What the sanitizer catches

| Group | Detected |
|---|---|
| **Contact** | Emails (also URL-encoded), international and US phone numbers, labelled local numbers, US and UK style street addresses, PO boxes |
| **Money** | Cards (network prefix and Luhn), IBANs (mod-97), labelled account and routing numbers, CVVs, PINs, one-time codes |
| **Identity** | US SSN, Emirates ID, Aadhaar (Verhoeff), Indian PAN, UK NINO, and labelled passports, driver licences, medical record numbers and dates of birth |
| **Names** | When something says it is a name: `Customer name: Jane Doe`, `my name is ...`, `Dr. ...`, or a JSON field such as `first_name` |
| **Credentials** | Keys for OpenAI, Anthropic, AWS, Google, GitHub, GitLab, Stripe, Slack, npm, PyPI, Hugging Face, SendGrid, Shopify and DigitalOcean, JWTs, bearer tokens, PEM private keys, passwords in URLs, `password=...` |
| **Network** | IPv4 and IPv6 (loopback is left alone), MAC addresses |

- **It reads structure, not only text.** Tool arguments and JSON tool results are parsed, so `{"password": "correct horse"}` is masked because of its field name.
- **Found once, masked everywhere.** A labelled name or password is masked in the rest of the request too.
- **Originals stay in memory.** They are never written to disk. Receipts are always sanitized, including PII the model produced itself.
- **What it cannot read, it reports.** Images, PDFs, audio and file uploads are listed as `unscanned` in the receipt or log. Set `AGENTFUSE_BLOCK_UNSCANNED=on` to refuse them.

Make it yours:

```bash
AGENTFUSE_PATTERNS='{"EMPLOYEE_ID": "EMP-\\d{6}", "PROJECT": "Bluebird|Nightjar"}'   # your own identifiers
AGENTFUSE_ALLOW='.*@mycompany\.com|support@.*'                                       # never mask these
AGENTFUSE_BLOCK_KINDS=SECRET,PRIVATE_KEY                                             # refuse, do not just mask
```

Use it without the proxy. The exit code is 1 if anything was masked, so it can gate CI or a commit hook:

```bash
python agentfuse.py scan < transcript.txt > clean.txt
```

Every kind has labelled examples in [`test_sanitizer.py`](test_sanitizer.py), along with lookalikes that must be left alone. One miss fails CI. It is a regression suite, not a measured recall rate on real-world data: test it on your own before you rely on it.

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
| `AGENTFUSE_PATTERNS` | `{}` | JSON, `{"KIND": "regex"}`: extra values to mask |
| `AGENTFUSE_ALLOW` | empty | Regex. A value that fully matches is never masked |
| `AGENTFUSE_BLOCK_KINDS` | empty | Comma list of kinds that get `403 sensitive_data` instead of masking |
| `AGENTFUSE_BLOCK_UNSCANNED` | `off` | `on` refuses images, files and uploads with `403 unscanned` |
| `AGENTFUSE_OPENAI_URL` | `https://api.openai.com` | Any OpenAI-compatible upstream |
| `AGENTFUSE_ANTHROPIC_URL` | `https://api.anthropic.com` | Upstream for `/v1/messages*` |
| `AGENTFUSE_PRICES` | built in | JSON, `{"model-prefix": [input_usd_per_1M, output_usd_per_1M]}` |
| `AGENTFUSE_DB` | `agentfuse.db` | SQLite path (`/data/agentfuse.db` in the container) |
| `HOST`, `PORT` | `127.0.0.1`, `8787` | Listen address |

## Dashboard and admin API

The dashboard lives at `/agentfuse/dashboard`. Sign in with `AGENTFUSE_ADMIN_TOKEN`. Pick a period (24 hours, 7 days, 30 days or all time) and the top of the page answers five questions:

| Figure | What it means |
|---|---|
| **AI spend** | What the calls cost, per run, and against the period before |
| **Spend avoided** | An estimate: requests stopped before they reached the provider, at that run's average cost |
| **Private data removed** | Requests that had personal data or credentials masked, and any with content that could not be scanned |
| **Stopped by AgentFuse** | Requests refused, with the reasons: over budget, looping, denied, timed out |
| **Decided by people** | Gated actions approved, denied or timed out, and how long an answer usually takes |

Below that, every agent run is drawn as a wire through the guards, in the order they act: budget, private data, loop check, model, approval. If a guard stops the run, the wire is cut there. Beside it are the tool calls waiting for your decision and a live activity feed. Click a run for its full receipt.

```bash
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" localhost:8787/agentfuse/stats
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" localhost:8787/agentfuse/runs
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" localhost:8787/agentfuse/events
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" "localhost:8787/agentfuse/kpis?days=7"
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" localhost:8787/agentfuse/approvals
curl -H "Authorization: Bearer $AGENTFUSE_ADMIN_TOKEN" localhost:8787/agentfuse/runs/<run>/receipt
```

`GET /health` is open for health checks.

## FAQ

**Does AgentFuse see or store my OpenAI or Anthropic API key?**
It forwards your `Authorization` or `x-api-key` header to the provider and never writes it to disk or logs.

**How much latency does it add?**
About 0.5 ms per KB of prompt text for the sanitizer (5 ms for 10 KB, 50 ms for 100 KB, measured on a laptop), plus about 3 ms for proxying and the receipt write.

**Does it work with streaming?**
Yes. Streams are passed through live and metered. A stream that might call a gated tool is buffered so it can be held for approval. Real values are put back inside the stream, even when a placeholder is split across chunks.

**Does any data leave my network?**
Only the sanitized request to the provider you already use, plus the approval webhook if you set one (run id, tool names and link only). There is no telemetry.

**Which providers are supported?**
OpenAI and Azure OpenAI (Chat Completions and Responses), Anthropic (Messages), and any OpenAI-compatible server. Bedrock and Gemini native APIs are on the roadmap.

**Is this a replacement for an LLM gateway?**
No. It does not do routing, caching or fallbacks. It does one job, guarding agent runs, and can sit in front of a gateway.

## Known limits

- A streamed loop is caught on the next call, not mid-stream.
- The budget is checked before each call, so one call can overshoot the cap by its own cost.
- Detection is rules, not a language model. A name with nothing around it to say so ("Sarah Connor can't log in"), a CSV column of names, or an address in an unusual format gets through. Add known values with `AGENTFUSE_PATTERNS`.
- Text inside images, PDFs, audio and uploaded files is not read.
- Batch results keep their placeholders: they arrive long after the request.
- After a restart, or on another replica, replies in an OpenAI Responses conversation started earlier keep placeholders for the older values.
- One process, one SQLite file. Fine for a team; move spend tracking to Postgres or Redis for many replicas.

## Roadmap

- [ ] Amazon Bedrock and Google Gemini native APIs
- [ ] Opt-in model-based detection for names and addresses in free text
- [ ] Postgres or Redis backend for multi-replica deployments
- [ ] PDF export of receipts for audits
- [ ] Approval links over WhatsApp and email
- [ ] OpenTelemetry spans for every decision

Want one of these sooner? [Open an issue](https://github.com/vishalm/agentfuse/issues/new/choose) or send a PR.

## Development

```bash
python site/build.py               # website into site/dist (copy lives in site/content.en.json)
python -m unittest -v              # proxy tests and sanitizer evals against a fake upstream, no network
python live_eval.py                # 8 checks against a real model, well under one US cent; run before a release
docker compose --profile dev up    # source bind-mounted; restart the container to pick up edits
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Found a security issue? See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). If AgentFuse saved you money or an incident, a star helps other teams find it.

Last reviewed: 2026-12-31.
