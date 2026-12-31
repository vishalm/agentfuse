"""Live evals: a real model behind a running AgentFuse. Costs well under one US cent. All personal data here is made up.

  docker compose up -d --build && python live_eval.py

Needs AZURE_OPENAI_API_KEY and AZURE_OPENAI_DEPLOYMENT (environment or .env), or OPENAI_API_KEY and OPENAI_MODEL.
Pass criterion, fixed up front: every check passes. Exit code 1 otherwise.
"""
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote

ENV = dict(os.environ)
if Path(".env").exists():
    for line in Path(".env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            ENV.setdefault(k.strip(), v.strip().strip("\"'"))
PROXY = ENV.get("AGENTFUSE", "http://localhost:8787")
AZURE = bool(ENV.get("AZURE_OPENAI_API_KEY"))
KEY = ENV.get("AZURE_OPENAI_API_KEY") or ENV.get("OPENAI_API_KEY") or sys.exit("no API key: see the top of this file")
MODEL = ENV.get("AZURE_OPENAI_DEPLOYMENT") or ENV.get("OPENAI_MODEL") or sys.exit("no model: see the top of this file")
BASE = "/openai/v1" if AZURE else "/v1"
STAMP = time.strftime("%H%M%S")

EMAIL, CARD, PHONE, NAME = "jane.doe@example.com", "4111 1111 1111 1111", "+971 50 123 4567", "Jane Doe"
PERSON = f"Customer name: {NAME}\nEmail: {EMAIL}\nCard: {CARD}\nPhone: {PHONE}"


def http(path, body=None, token=None, run=None, form=False):
    head = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json"}
    if token:
        head["Authorization"] = "Bearer " + token
    else:
        head.update({"api-key": KEY} if AZURE else {"Authorization": "Bearer " + KEY})
    if run:
        head["X-AgentFuse-Run"] = f"live-{run}-{STAMP}"
    data = body.encode() if form else json.dumps(body).encode() if body is not None else None
    try:
        with urllib.request.urlopen(urllib.request.Request(PROXY + path, data, head), timeout=180) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def admin(path):
    status, out = http("/agentfuse/" + path, token=ENV.get("AGENTFUSE_ADMIN_TOKEN", "change-me-admin-token"))
    assert status == 200, f"admin API said {status}: {out[:200]}"
    return json.loads(out)


def receipt(run):
    return admin("runs/" + quote(f"live-{run}-{STAMP}", safe="") + "/receipt")


def ok(result):
    assert result[0] == 200, f"HTTP {result[0]}: {result[1][:400]}"
    return result[1]


def assert_provider_never_saw(run, *values):
    r = receipt(run)
    assert r["events"], "no receipt was written"
    assert r["intact"], "receipt chain is broken"
    for v in values:
        assert v not in json.dumps(r, ensure_ascii=False), f"leaked: {v}"
    return r["events"][-1]["detail"]


def chat(text, **extra):
    return {"model": MODEL, "messages": [{"role": "user", "content": text}], **extra}


def tool(name, **props):
    return {"type": "function", "function": {"name": name, "description": name.replace("_", " "), "parameters": {
        "type": "object", "properties": {k: {"type": v} for k, v in props.items()}, "required": list(props)}}}


def masks_and_restores():
    out = json.loads(ok(http(BASE + "/chat/completions", chat(
        PERSON + "\n\nRepeat the four values above exactly as written, one per line, nothing else."), run="mask")))
    text = out["choices"][0]["message"]["content"]
    for v in (NAME, EMAIL, CARD, PHONE):
        assert v in text, f"{v} was not restored in: {text!r}"
    d = assert_provider_never_saw("mask", NAME, EMAIL, CARD, PHONE)
    assert d["redacted"] == ["CARD", "EMAIL", "NAME", "PHONE"], d["redacted"]
    assert d["usd"] > 0 and not d["usage_estimated"], "cost was not metered from real usage"


def restores_in_a_stream():
    raw = ok(http(BASE + "/chat/completions", chat(
        PERSON + "\n\nWrite one sentence that contains the name, the email and the phone exactly as written.",
        stream=True), run="stream"))
    text = ""
    for line in raw.splitlines():
        if line.startswith("data: {"):
            for ch in json.loads(line[6:])["choices"]:
                text += (ch.get("delta") or {}).get("content") or ""
    for v in (NAME, EMAIL, PHONE):
        assert v in text, f"{v} was not restored in: {text!r}"
    assert not assert_provider_never_saw("stream", NAME, EMAIL, PHONE)["usage_estimated"], "stream was not metered"


def restores_tool_arguments():
    out = json.loads(ok(http(BASE + "/chat/completions", chat(
        f"Look up the customer with email {EMAIL}.", tools=[tool("lookup_customer", email="string")],
        tool_choice="required"), run="tool")))
    args = json.loads(out["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"])
    assert args == {"email": EMAIL}, args
    assert_provider_never_saw("tool", EMAIL)


def remembers_a_responses_conversation():
    first = json.loads(ok(http(BASE + "/responses", {
        "model": MODEL, "input": f"My email is {EMAIL}. Reply with OK."}, run="responses")))
    second = ok(http(BASE + "/responses", {
        "model": MODEL, "previous_response_id": first["id"],
        "input": "My colleague is bob@example.org. List both email addresses, mine first."}, run="responses"))
    text = "".join(c.get("text", "") for o in json.loads(second)["output"] for c in o.get("content") or [])
    assert EMAIL in text and "bob@example.org" in text, text
    assert text.index(EMAIL) < text.index("bob@example.org"), f"people were mixed up: {text!r}"
    assert_provider_never_saw("responses", EMAIL, "bob@example.org")


def guards_azure_deployment_paths():
    body = {"messages": [{"role": "user", "content": f"Repeat exactly: {EMAIL}"}]}  # no model, as Azure allows
    out = ok(http(f"/openai/deployments/{MODEL}/chat/completions?api-version=2025-04-01-preview", body, run="azure"))
    assert EMAIL in json.loads(out)["choices"][0]["message"]["content"], out[:300]
    d = assert_provider_never_saw("azure", EMAIL)
    assert d["model"] == MODEL and d["usd"] > 0, d


def stops_a_loop():
    turn = [{"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function", "function": {
                "name": "web_search", "arguments": '{"q": "competitor pricing"}'}}]},
            {"role": "tool", "tool_call_id": "c1", "content": "no results"}]
    status, out = http(BASE + "/chat/completions", {"model": MODEL, "messages": [
        {"role": "user", "content": "find competitor pricing"}, *turn * 3]}, run="loop")
    assert (status, json.loads(out)["error"]["code"]) == (403, "loop"), out


def human_decides(decision, want):
    name = "refund-" + decision
    result = []
    t = threading.Thread(target=lambda: result.append(http(BASE + "/chat/completions", chat(
        f"Refund 48 dollars for order A-1009 to {EMAIL}. Use the tool now.",
        tools=[tool("issue_refund", order="string", amount="number", email="string")],
        tool_choice="required"), run=name)))
    t.start()
    pending = []
    while t.is_alive() and not pending:
        time.sleep(0.5)
        pending = [a for a in admin("approvals") if a["run"] == f"live-{name}-{STAMP}"]
    assert pending, f"never held for approval: {result} (is issue_refund in AGENTFUSE_GATED_TOOLS?)"
    assert not result, "the call was returned before anyone decided"
    http("/agentfuse/approve/" + pending[0]["id"], "decision=" + decision, form=True)
    t.join()
    assert result[0][0] == want, result
    assert (EMAIL in result[0][1]) == (want == 200), result
    assert_provider_never_saw(name, EMAIL)


CHECKS = [
    ("masks four kinds of PII and restores them in the reply", masks_and_restores),
    ("restores PII inside a live stream", restores_in_a_stream),
    ("restores PII in tool arguments", restores_tool_arguments),
    ("keeps two people apart across a Responses conversation", remembers_a_responses_conversation),
    ("stops a loop before it reaches the model", stops_a_loop),
    ("releases a gated tool call after approval", lambda: human_decides("approve", 200)),
    ("blocks a gated tool call after denial", lambda: human_decides("deny", 403)),
] + ([("guards Azure deployment paths with no model in the body", guards_azure_deployment_paths)] if AZURE else [])


def main() -> int:
    results = {}

    def run(name, check):
        t = time.perf_counter()
        try:
            check()
            results[name] = ("PASS", "")
        except Exception as e:  # report every failure, then exit 1
            results[name] = ("FAIL", f"{type(e).__name__}: {e}")
        results[name] += (time.perf_counter() - t,)

    threads = [threading.Thread(target=run, args=c) for c in CHECKS]
    [t.start() for t in threads]
    [t.join() for t in threads]
    for name, _ in CHECKS:
        verdict, why, took = results[name]
        print(f"{verdict}  {took:5.1f}s  {name}" + (f"\n      {why}" if why else ""))
    failed = sum(r[0] == "FAIL" for r in results.values())
    spent = sum(r["spent_usd"] for r in admin("runs") if r["run"].endswith("-" + STAMP))
    print(f"{len(CHECKS) - failed} of {len(CHECKS)} passed, {MODEL}, ${spent:.4f} spent")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
