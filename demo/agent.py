"""Four misbehaving agents, played against AgentFuse and a fake provider. No API key needed."""
import json
import os
import time
import urllib.error
import urllib.request

PROXY = os.environ.get("AGENTFUSE", "http://localhost:8787")
FAKE = os.environ.get("FAKE_LLM", "http://localhost:9911")
PACE = float(os.environ.get("PACE", "1.2"))
DASH = os.environ.get("DASHBOARD_URL", "http://localhost:8787/agentfuse/dashboard")
G, R, Y, B, D, X = "\033[32m", "\033[31m", "\033[33m", "\033[1m", "\033[2m", "\033[0m"


def call(run, messages, **extra):
    body = json.dumps({"model": "gpt-4o", "messages": messages, **extra}).encode()
    req = urllib.request.Request(PROXY + "/v1/chat/completions", data=body, headers={
        "Content-Type": "application/json", "Authorization": "Bearer sk-demo", "X-AgentFuse-Run": run})
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def show(status, body):
    if status == 200:
        print(f"   {G}200 allowed{X}")
    else:
        print(f"   {R}{status} blocked: {body['error']['code']}{X} {D}{body['error']['message']}{X}")


def step(title):
    time.sleep(PACE)
    print(f"\n{B}{title}{X}")


def main():
    stamp = time.strftime("%H%M%S")
    print(f"{B}AgentFuse demo{X}  {D}dashboard: {DASH}  (token: demo){X}")

    step("1. Support bot pastes customer data into a prompt")
    prompt = "Customer jane.doe@acme.com, card 4111 1111 1111 1111, phone +971 50 123 4567: app crashes on login"
    print(f"   agent sends:    {prompt}")
    show(*call(f"support-bot-{stamp}", [{"role": "user", "content": prompt}]))
    seen = json.loads(urllib.request.urlopen(FAKE + "/last").read())["messages"][0]["content"]
    print(f"   provider saw:   {Y}{seen}{X}")

    step("2. Nightly report agent sends a huge prompt (budget cap $5 per run)")
    msgs = [{"role": "user", "content": "summarize every log line from last month"}]
    print("   call 1 ($9.50) ...", end="")
    show(*call(f"nightly-report-{stamp}", msgs))
    print("   call 2 ...", end="")
    show(*call(f"nightly-report-{stamp}", msgs + [{"role": "user", "content": "now the week before"}]))

    step("3. Research agent gets stuck calling the same tool")
    turn = [{"role": "assistant", "content": None, "tool_calls": [{"id": "c", "type": "function",
             "function": {"name": "web_search", "arguments": '{"q": "competitor pricing"}'}}]},
            {"role": "tool", "tool_call_id": "c", "content": "no results"}]
    msgs = [{"role": "user", "content": "research competitor pricing"}]
    for i in range(1, 4):
        time.sleep(PACE / 2)
        print(f"   web_search attempt {i} ...", end="")
        status, body = call(f"research-agent-{stamp}", msgs)
        show(status, body)
        if status != 200:
            break
        msgs += turn

    step("4. Refund bot wants to issue a $480 refund (issue_refund needs a human)")
    print(f"   {Y}waiting for approval: open {DASH} and click Approve or Deny{X}")
    tools = [{"type": "function", "function": {"name": "issue_refund", "parameters": {"type": "object"}}}]
    status, body = call(f"refund-bot-{stamp}", [{"role": "user", "content": "refund order A-1009 for jane.doe@acme.com"}],
                        tools=tools)
    show(status, body)
    if status == 200:
        args = body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
        print(f"   tool call your code receives: {args}  {D}(real email restored){X}")
    print(f"\n{B}Done.{X} See every run, cost and receipt at {DASH}")


if __name__ == "__main__":
    main()
