"""End-to-end tests against a fake upstream. Run: python -m unittest -v"""
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import agentfuse as af


class Fake(BaseHTTPRequestHandler):
    """Upstream stand-in: replies with whatever the test queued, records what it got."""
    replies: list = []
    seen: list = []

    def log_message(self, *_):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        Fake.seen.append({"path": self.path, "body": json.loads(body) if body else None,
                          "headers": dict(self.headers)})
        status, ctype, payload = Fake.replies.pop(0)
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST


def serve(server):
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}"


def openai_reply(content="ok", tool_calls=None, usage=(100, 50)):
    msg = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = [{"id": f"call_{i}", "type": "function",
                              "function": {"name": n, "arguments": json.dumps(a)}}
                             for i, (n, a) in enumerate(tool_calls)]
    return (200, "application/json", {"choices": [{"index": 0, "message": msg}],
                                      "usage": {"prompt_tokens": usage[0], "completion_tokens": usage[1]}})


def sse(events):
    return (200, "text/event-stream",
            "".join(f"data: {json.dumps(e) if not isinstance(e, str) else e}\n\n" for e in events).encode())


class ProxyTest(unittest.TestCase):
    def setUp(self):
        Fake.replies, Fake.seen = [], []
        self.up = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        up_url = serve(self.up)
        self.db = tempfile.mkdtemp()
        self.cfg = af.Config(openai_url=up_url, anthropic_url=up_url, max_usd_per_run=1.0, loop_limit=3,
                             gated_tools=frozenset({"issue_refund"}), approval_timeout=5,
                             db_path=os.path.join(self.db, "t.db"), admin_token="secret-token")
        self.px = af.make_server(self.cfg, ("127.0.0.1", 0))
        self.url = serve(self.px)

    def tearDown(self):
        for s in (self.px, self.up):
            s.shutdown()
            s.server_close()

    def call(self, body, path="/v1/chat/completions", run="r1", headers=None):
        h = {"Content-Type": "application/json", "Authorization": "Bearer sk-user", **(headers or {})}
        if run:
            h["X-AgentFuse-Run"] = run
        req = urllib.request.Request(self.url + path, data=json.dumps(body).encode(), headers=h)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.read(), dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers)

    def get(self, path, token="secret-token"):
        req = urllib.request.Request(self.url + path, headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def chat(self, *msgs, **extra):
        return {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": m} for m in msgs], **extra}

    # ---------------------------------------------------------- sanitizer

    def test_pii_never_reaches_upstream_and_is_restored_for_the_client(self):
        Fake.replies.append(openai_reply("Will email [EMAIL_1]",
                                         tool_calls=[("send_email", {"to": "[EMAIL_1]"})]))
        status, out, _ = self.call(self.chat(
            "Refund card 4111 1111 1111 1111 for jane.doe@acme.com, Emirates ID 784-1990-1234567-1, "
            "phone +971 50 123 4567, IBAN AE07 0331 2345 6789 0123 456, key sk-abcdefghijklmnopqrstuvwx"))
        self.assertEqual(status, 200)
        sent = json.dumps(Fake.seen[0]["body"])
        for secret in ("4111", "jane.doe@acme.com", "784-1990", "+971", "AE07", "sk-abcdef"):
            self.assertNotIn(secret, sent)
        for ph in ("[CARD_1]", "[EMAIL_1]", "[EMIRATES_ID_1]", "[PHONE_1]", "[IBAN_1]", "[SECRET_1]"):
            self.assertIn(ph, sent)
        reply = json.loads(out)["choices"][0]["message"]
        self.assertEqual(reply["content"], "Will email jane.doe@acme.com")
        self.assertEqual(json.loads(reply["tool_calls"][0]["function"]["arguments"]), {"to": "jane.doe@acme.com"})
        # the provider's auth header still goes through untouched
        self.assertEqual(Fake.seen[0]["headers"]["Authorization"], "Bearer sk-user")

    def test_receipt_holds_only_sanitized_text(self):
        Fake.replies.append(openai_reply())
        self.call(self.chat("mail bob@example.org"))
        _, body = self.get("/agentfuse/runs/r1/receipt")
        self.assertNotIn("bob@example.org", body.decode())
        self.assertIn("[EMAIL_1]", body.decode())

    def test_validators_reject_lookalikes(self):
        r = af.Redactor()
        self.assertEqual(r.text("order 4111 1111 1111 1112"), "order 4111 1111 1111 1112")  # Luhn fails
        self.assertEqual(r.text("ref GB00 0000 0000 0000 00"), "ref GB00 0000 0000 0000 00")  # mod97 fails
        self.assertEqual(r.text("ref GB82 WEST 1234 5698 7654 32"), "ref [IBAN_1]")
        self.assertEqual(r.text("call 555-123"), "call 555-123")

    def test_same_value_same_placeholder(self):
        r = af.Redactor()
        self.assertEqual(r.text("a@b.co and c@d.co and a@b.co"), "[EMAIL_1] and [EMAIL_2] and [EMAIL_1]")

    def test_signed_and_binary_fields_untouched(self):
        r = af.Redactor()
        body = {"model": "m", "messages": [{"role": "assistant", "content": [
            {"type": "thinking", "thinking": "mail a@b.co", "signature": "x"},
            {"type": "image", "source": {"type": "base64", "data": "4111111111111111"}},
            {"type": "text", "text": "mail a@b.co"}]}]}
        out = r.body(body)["messages"][0]["content"]
        self.assertEqual(out[0]["thinking"], "mail a@b.co")
        self.assertEqual(out[1]["source"]["data"], "4111111111111111")
        self.assertEqual(out[2]["text"], "mail [EMAIL_1]")

    def test_sanitizer_can_be_turned_off(self):
        self.cfg.sanitize = False
        Fake.replies.append(openai_reply())
        self.call(self.chat("a@b.co"))
        self.assertIn("a@b.co", json.dumps(Fake.seen[0]["body"]))

    # ------------------------------------------------------------ budget

    def test_budget_kill_switch(self):
        Fake.replies.append(openai_reply(usage=(10_000_000, 0)))  # $1.50 on gpt-4o-mini
        self.assertEqual(self.call(self.chat("hi"))[0], 200)       # paid call is returned
        status, out, _ = self.call(self.chat("hi"))
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(out)["error"]["code"], "budget")
        self.assertEqual(len(Fake.seen), 1)                         # never reached upstream

    def test_other_runs_unaffected(self):
        Fake.replies += [openai_reply(usage=(10_000_000, 0)), openai_reply()]
        self.call(self.chat("hi"))
        self.assertEqual(self.call(self.chat("hi"), run="other")[0], 200)

    def test_unknown_model_is_priced_high_not_free(self):
        self.assertGreater(af.price_of("mystery-model", {"input_tokens": 1_000_000}, af.PRICES), 1)
        self.assertAlmostEqual(af.price_of("gpt-4o-mini-2024", {"prompt_tokens": 1_000_000}, af.PRICES), 0.15)
        self.assertAlmostEqual(af.price_of("claude-opus-5-5", {"output_tokens": 1_000_000}, af.PRICES), 20)

    def test_point_release_does_not_inherit_an_older_price(self):
        self.assertEqual(af.price_of("gpt-5.9", {"input_tokens": 1_000_000}, af.PRICES), af.UNKNOWN_PRICE[0])
        self.assertAlmostEqual(af.price_of("gpt-5.4-mini", {"output_tokens": 1_000_000}, af.PRICES), 4.5)

    def test_azure_deployment_path_gets_every_guard(self):
        path = "/openai/deployments/gpt-4o-mini/chat/completions?api-version=2025-04-01-preview"
        body = {k: v for k, v in self.loop_history(2).items() if k != "model"}  # Azure needs no model in the body
        Fake.replies.append(openai_reply(tool_calls=[("search", {"q": "x"})]))
        self.assertEqual(self.call({**body, "user": "a@b.co"}, path=path, headers={"api-key": "k"})[0], 403)
        self.assertEqual((Fake.seen[0]["path"], Fake.seen[0]["body"]["user"]), (path, "[EMAIL_1]"))
        run = json.loads(self.get("/agentfuse/runs")[1])[0]
        self.assertEqual((run["model"], run["killed"], run["calls"]), ("gpt-4o-mini", "loop", 1))
        Fake.replies.append(sse(["[DONE]"]))
        self.call({"messages": [], "stream": True}, path=path, run="s")
        self.assertTrue(Fake.seen[1]["body"]["stream_options"]["include_usage"])

    def test_missing_usage_is_estimated(self):
        Fake.replies.append((200, "application/json", {"choices": [{"message": {"content": "x" * 400}}]}))
        self.call(self.chat("hi"))
        _, body = self.get("/agentfuse/runs/r1/receipt")
        ev = json.loads(body)["events"][0]["detail"]
        self.assertTrue(ev["usage_estimated"])
        self.assertGreater(ev["usd"], 0)

    def test_auto_run_id_groups_a_conversation(self):
        Fake.replies += [openai_reply(usage=(10_000_000, 0))]
        self.call(self.chat("task A"), run=None)
        status, _, _ = self.call(self.chat("task A", "next step"), run=None)
        self.assertEqual(status, 403)  # same first message, same run, budget already blown

    # -------------------------------------------------------------- loop

    def loop_history(self, n):
        call = {"role": "assistant", "content": None, "tool_calls": [
            {"id": "c", "type": "function", "function": {"name": "search", "arguments": '{"q": "x"}'}}]}
        msgs = [{"role": "user", "content": "go"}]
        for _ in range(n):
            msgs += [call, {"role": "tool", "tool_call_id": "c", "content": "nothing"}]
        return {"model": "gpt-4o-mini", "messages": msgs}

    def test_loop_kill_on_third_identical_call(self):
        Fake.replies.append(openai_reply(tool_calls=[("search", {"q": "x"})]))
        status, out, _ = self.call(self.loop_history(2))
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(out)["error"]["code"], "loop")
        # the run stays dead
        self.assertEqual(self.call(self.chat("go"))[0], 403)

    def test_loop_detected_from_history_alone(self):
        status, _, _ = self.call(self.loop_history(3))
        self.assertEqual(status, 403)
        self.assertEqual(Fake.seen, [])

    def test_different_args_are_not_a_loop(self):
        Fake.replies.append(openai_reply(tool_calls=[("search", {"q": "y"})]))
        self.assertEqual(self.call(self.loop_history(2))[0], 200)

    def test_arg_key_order_does_not_hide_a_loop(self):
        self.assertEqual(af._canon('{"a":1,"b":2}'), af._canon('{"b": 2, "a": 1}'))

    def test_loop_with_pii_args_still_detected(self):
        call = {"role": "assistant", "content": None, "tool_calls": [
            {"id": "c", "type": "function", "function": {"name": "mail", "arguments": '{"to": "a@b.co"}'}}]}
        msgs = [{"role": "user", "content": "go"}, call, {"role": "tool", "tool_call_id": "c", "content": "x"},
                call, {"role": "tool", "tool_call_id": "c", "content": "x"}]
        Fake.replies.append(openai_reply(tool_calls=[("mail", {"to": "[EMAIL_1]"})]))
        status, _, _ = self.call({"model": "gpt-4o-mini", "messages": msgs})
        self.assertEqual(status, 403)

    # ---------------------------------------------------------- approvals

    def decide_when_pending(self, decision, delay=0.3):
        def go():
            time.sleep(delay)
            aid = self.px.store.q("SELECT id FROM approvals WHERE status='pending'")[0][0]
            # a GET (Slack link unfurl) must never approve
            self.assertEqual(self.get(f"/agentfuse/approve/{aid}")[0], 200)
            self.assertEqual(self.px.store.q("SELECT status FROM approvals")[0][0], "pending")
            req = urllib.request.Request(f"{self.url}/agentfuse/approve/{aid}",
                                         data=f"decision={decision}".encode())
            urllib.request.urlopen(req, timeout=5).close()
        threading.Thread(target=go, daemon=True).start()

    def test_gated_tool_waits_for_approval(self):
        Fake.replies.append(openai_reply(tool_calls=[("issue_refund", {"amount": 50})]))
        self.decide_when_pending("approve")
        status, out, _ = self.call(self.chat("refund"))
        self.assertEqual(status, 200)
        self.assertIn("issue_refund", out.decode())

    def test_denied_tool_is_blocked(self):
        Fake.replies.append(openai_reply(tool_calls=[("issue_refund", {"amount": 50})]))
        self.decide_when_pending("deny")
        status, out, _ = self.call(self.chat("refund"))
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(out)["error"]["code"], "approval_denied")

    def test_approval_timeout_fails_closed(self):
        self.cfg.approval_timeout = 0.3
        Fake.replies.append(openai_reply(tool_calls=[("issue_refund", {"amount": 50})]))
        status, out, _ = self.call(self.chat("refund"))
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(out)["error"]["code"], "approval_expired")

    def test_ungated_tool_passes(self):
        Fake.replies.append(openai_reply(tool_calls=[("lookup", {"id": 1})]))
        self.assertEqual(self.call(self.chat("x"))[0], 200)
        self.assertEqual(self.px.store.q("SELECT COUNT(*) FROM approvals")[0][0], 0)

    def test_bad_decision_rejected(self):
        self.px.store.q("INSERT INTO approvals VALUES ('a1','r','[]','pending',0,NULL,NULL)")
        req = urllib.request.Request(f"{self.url}/agentfuse/approve/a1", data=b"decision=maybe")
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(e.exception.code, 400)

    # ---------------------------------------------------------- streaming

    def test_openai_stream_is_metered_and_passed_through(self):
        Fake.replies.append(sse([
            {"choices": [{"index": 0, "delta": {"content": "hel"}}]},
            {"choices": [{"index": 0, "delta": {"content": "lo"}}]},
            {"choices": [], "usage": {"prompt_tokens": 1000, "completion_tokens": 10}}, "[DONE]"]))
        status, out, headers = self.call(self.chat("hi", stream=True))
        self.assertEqual(status, 200)
        self.assertIn("text/event-stream", headers["Content-Type"])
        self.assertIn(b"[DONE]", out)
        self.assertTrue(Fake.seen[0]["body"]["stream_options"]["include_usage"])
        _, body = self.get("/agentfuse/runs/r1/receipt")
        ev = json.loads(body)["events"][0]["detail"]
        self.assertFalse(ev["usage_estimated"])
        self.assertEqual(ev["usage"]["prompt_tokens"], 1000)
        self.assertEqual(json.loads(ev["response"]), {"stream": [{"content": "hello"}]})

    def test_anthropic_stream_with_gated_tool_is_held(self):
        Fake.replies.append(sse([
            {"type": "message_start", "message": {"usage": {"input_tokens": 500, "output_tokens": 1}}},
            {"type": "content_block_start", "index": 0,
             "content_block": {"type": "tool_use", "id": "t", "name": "issue_refund", "input": {}}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": '{"amou'}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": 'nt": 9}'}},
            {"type": "message_delta", "usage": {"output_tokens": 40}}]))
        self.decide_when_pending("deny")
        body = {"model": "claude-haiku-5-5", "max_tokens": 100, "stream": True,
                "tools": [{"name": "issue_refund", "input_schema": {"type": "object"}}],
                "messages": [{"role": "user", "content": "refund"}]}
        status, out, _ = self.call(body, path="/v1/messages", headers={"anthropic-version": "2023-06-01"})
        self.assertEqual(status, 403)
        self.assertNotIn("stream_options", Fake.seen[0]["body"])
        shown = json.loads(self.px.store.q("SELECT calls FROM approvals")[0][0])
        self.assertEqual(shown, [{"tool": "issue_refund", "args": {"amount": 9}}])

    def test_anthropic_non_stream_tool_use(self):
        calls, usage = af.inspect(json.dumps({"content": [
            {"type": "text", "text": "x"}, {"type": "tool_use", "name": "f", "input": {"b": 1, "a": 2}}],
            "usage": {"input_tokens": 5, "output_tokens": 6}}).encode(), sse=False)
        self.assertEqual(calls, [("f", '{"a":2,"b":1}')])
        self.assertEqual(usage, {"input_tokens": 5, "output_tokens": 6})

    # -------------------------------------------------- receipts and admin

    def test_receipt_chain_detects_tampering(self):
        Fake.replies += [openai_reply(), openai_reply()]
        self.call(self.chat("a"))
        self.call(self.chat("b"))
        status, body = self.get("/agentfuse/runs/r1/receipt")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["intact"])
        self.px.store.q("UPDATE events SET detail = replace(detail, 'gpt-4o-mini', 'gpt-4o') WHERE seq=1")
        self.assertFalse(json.loads(self.get("/agentfuse/runs/r1/receipt")[1])["intact"])
        self.assertFalse(json.loads(self.get("/agentfuse/stats")[1])["chain_intact"])

    def test_deleted_event_breaks_chain(self):
        Fake.replies += [openai_reply(), openai_reply()]
        self.call(self.chat("a"))
        self.call(self.chat("b"))
        self.assertTrue(self.px.store.verify_chain())
        self.px.store.q("DELETE FROM events WHERE seq=1")
        self.assertFalse(self.px.store.verify_chain())

    def test_admin_requires_token(self):
        self.assertEqual(self.get("/agentfuse/stats", token="wrong")[0], 401)
        self.cfg.admin_token = ""
        self.assertEqual(self.get("/agentfuse/stats")[0], 503)

    def test_stats_report_blocks_and_savings(self):
        Fake.replies.append(openai_reply(usage=(10_000_000, 0)))
        self.call(self.chat("hi"))
        self.call(self.chat("hi"))
        stats = json.loads(self.get("/agentfuse/stats")[1])
        self.assertEqual(stats["blocked_calls"], 1)
        self.assertGreater(stats["saved_usd_estimate"], 1)
        self.assertEqual(stats["killed_runs"][0]["reason"], "budget")

    # ---------------------------------------------------------- dashboard

    def test_dashboard_served_without_data_and_locked_down(self):
        req = urllib.request.Request(self.url + "/agentfuse/dashboard")
        with urllib.request.urlopen(req, timeout=5) as r:
            page, headers = r.read().decode(), dict(r.headers)
        self.assertIn("<title>AgentFuse</title>", page)
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertNotIn("innerHTML", page)  # all data goes through textContent
        self.assertNotRegex(page, "[\u2013\u2014]")

    def test_runs_and_pending_endpoints(self):
        Fake.replies += [openai_reply(), openai_reply(tool_calls=[("issue_refund", {"amount": 5})])]
        self.call(self.chat("a"), run="team/a b")
        self.cfg.approval_timeout = 2
        t = threading.Thread(target=self.call, args=(self.chat("refund"),), kwargs={"run": "r9"})
        t.start()
        for _ in range(40):
            pending = json.loads(self.get("/agentfuse/approvals")[1])
            if pending:
                break
            time.sleep(0.05)
        self.assertEqual(pending[0]["run"], "r9")
        self.assertEqual(pending[0]["calls"], [{"tool": "issue_refund", "args": {"amount": 5}}])
        self.assertEqual(json.loads(self.get("/agentfuse/stats")[1])["pending_approvals"], 1)
        t.join()
        runs = {r["run"]: r for r in json.loads(self.get("/agentfuse/runs")[1])}
        self.assertEqual(runs["team/a b"]["calls"], 1)
        self.assertIsNotNone(runs["team/a b"]["last_ts"])
        # run ids with slashes and spaces survive URL encoding
        status, body = self.get("/agentfuse/runs/team%2Fa%20b/receipt")
        self.assertEqual(json.loads(body)["run"], "team/a b")

    def test_events_feed_is_brief_and_runs_say_where_they_stopped(self):
        Fake.replies.append(openai_reply(tool_calls=[("search", {"q": "x"})]))
        self.call({**self.loop_history(2), "user": "a@b.co"})
        feed = json.loads(self.get("/agentfuse/events")[1])
        self.assertEqual([e["kind"] for e in feed], ["blocked", "call"])  # newest first
        self.assertEqual((feed[0]["reason"], feed[1]["tools"], feed[1]["redacted"]), ("loop", ["search"], ["EMAIL"]))
        self.assertFalse({"request", "response"} & feed[1].keys())
        run = json.loads(self.get("/agentfuse/runs")[1])[0]
        self.assertEqual((run["killed"], run["last_block"], run["model"], run["redacted"]),
                         ("loop", "loop", "gpt-4o-mini", ["EMAIL"]))
        self.assertEqual(json.loads(self.get("/agentfuse/stats")[1])["max_usd_per_run"], 1.0)

    def test_kpis_count_each_request_once(self):
        def kpis(q="days=1"):
            return json.loads(self.get("/agentfuse/kpis?" + q)[1])
        self.assertEqual((kpis()["requests"], kpis("days=0")["spent_usd"], kpis("days=x&tz=z")["stopped"]), (0, 0, 0))
        Fake.replies += [openai_reply(usage=(10_000_000, 0)),                      # $1.50, over the $1 cap
                         openai_reply(tool_calls=[("search", {"q": "x"})]),       # paid for, then stopped as a loop
                         openai_reply(tool_calls=[("issue_refund", {"a": 1})])]   # denied by a person
        self.call(self.chat("mail a@b.co"), run="big")
        self.call(self.chat("mail a@b.co"), run="big")                             # stopped before the provider
        self.call(self.loop_history(2), run="loop")
        self.decide_when_pending("deny")
        self.call(self.chat("refund"), run="refund")
        k = kpis("days=1&tz=240")
        self.assertEqual((k["requests"], k["stopped"], k["masked"], k["runs"]), (4, 3, 1, 3))
        self.assertEqual(k["reasons"], {"budget": 1, "loop": 1, "approval_denied": 1})
        self.assertEqual(k["kinds"], {"EMAIL": 1})
        self.assertAlmostEqual(k["avoided_usd"], 1.5)  # only the call that was never made
        self.assertAlmostEqual(k["spent_usd"], sum(k["models"].values()))
        self.assertAlmostEqual(k["spent_usd"], sum(b["usd"] for b in k["series"]))
        self.assertEqual(sum(b["allowed"] + b["stopped"] for b in k["series"]), k["requests"])
        self.assertEqual((len(k["series"]), k["approvals"]["denied"], k["before"]), (24, 1, None))
        # a day later the same events are the previous period
        later = self.px.store.kpis(1, now=time.time() + 86400)
        self.assertEqual((later["requests"], later["before"]["requests"]), (0, 4))
        self.assertEqual(self.px.store.kpis(0, now=time.time() + 90 * 86400)["requests"], 4)

    def test_orphaned_approvals_are_hidden(self):
        self.px.store.q("INSERT INTO approvals VALUES ('old','r','[]','pending',?,NULL,NULL)", time.time() - 60)
        self.px.store.q("INSERT INTO approvals VALUES ('new','r','[]','pending',?,NULL,NULL)", time.time())
        self.assertEqual([a["id"] for a in json.loads(self.get("/agentfuse/approvals")[1])], ["new"])

    def test_list_endpoints_need_token(self):
        for path in ("/agentfuse/runs", "/agentfuse/approvals", "/agentfuse/events", "/agentfuse/kpis"):
            self.assertEqual(self.get(path, token="nope")[0], 401)

    # ------------------------------------------------------- pass-through

    def test_upstream_errors_pass_through(self):
        Fake.replies.append((429, "application/json", {"error": {"message": "slow down"}}))
        status, out, _ = self.call(self.chat("hi"))
        self.assertEqual(status, 429)
        self.assertEqual(json.loads(out)["error"]["message"], "slow down")

    def test_non_model_requests_relay(self):
        Fake.replies.append((200, "application/json", {"data": [{"id": "gpt-4o"}]}))
        status, out = self.get("/v1/models", token="sk-user")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(out)["data"][0]["id"], "gpt-4o")

    def test_upstream_down_is_502(self):
        self.cfg.openai_url = "http://127.0.0.1:1"
        self.assertEqual(self.call(self.chat("hi"))[0], 502)

    def test_routes_by_path(self):
        Fake.replies.append((200, "application/json", {"content": [], "usage": {}}))
        self.call({"model": "claude-haiku-5-5", "messages": []}, path="/v1/messages")
        self.assertEqual(Fake.seen[0]["path"], "/v1/messages")

    def test_health(self):
        self.assertEqual(self.get("/health")[0], 200)

    def test_config_from_env(self):
        env = {"AGENTFUSE_GATED_TOOLS": "a, b,,", "AGENTFUSE_MAX_USD_PER_RUN": "2.5",
               "AGENTFUSE_PRICES": '{"my-model": [1, 2]}', "AGENTFUSE_SANITIZE": "off"}
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            c = af.Config.from_env()
        finally:
            for k, v in old.items():
                os.environ.pop(k) if v is None else os.environ.__setitem__(k, v)
        self.assertEqual(c.gated_tools, {"a", "b"})
        self.assertEqual(c.max_usd_per_run, 2.5)
        self.assertEqual(c.prices["my-model"], (1, 2))
        self.assertFalse(c.sanitize)


if __name__ == "__main__":
    unittest.main()
