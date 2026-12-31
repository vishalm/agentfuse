"""Sanitizer evals: a labelled corpus plus leak tests through the real proxy. Run: python -m unittest -v

Pass criteria: every value in MUST_MASK is gone from the output and restores exactly;
every text in MUST_KEEP comes out unchanged. One miss fails CI.
"""
import json
import os
import subprocess
import sys
import time
import unittest

import agentfuse as af
from test_agentfuse import Fake, ProxyTest as Base, openai_reply, sse

# Built at runtime so secret scanners do not flag this file.
STRIPE = "sk_" + "live_" + "a1B2" * 6
AWS = "AKIA" + "IOSFODNN7EXAMPLE"
GOOGLE = "AIza" + "Sy0" * 11 + "ab"
GITHUB = "github" + "_pat_" + "11ABCDEFG0" * 4
PEM = "-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEabc\ndef==\n-----END RSA PRIVATE " + "KEY-----"

MUST_MASK = [  # kind, text, the value that must disappear
    ("EMAIL", "write to jane.doe+x@mail.acme.co.uk.", "jane.doe+x@mail.acme.co.uk"),
    ("EMAIL", "josé@acme.com", "josé@acme.com"),
    ("EMAIL", "https://x.io/u?mail=jane%40acme.com&a=1", "jane%40acme.com"),
    ("CARD", "card 4111 1111 1111 1111 12/27", "4111 1111 1111 1111"),
    ("CARD", "4111-1111-1111-1111, cvv 123", "4111-1111-1111-1111"),
    ("CARD", "order 4812 4111 1111 1111 1111", "4111 1111 1111 1111"),
    ("CARD", "amex 3782 822463 10005", "3782 822463 10005"),
    ("CARD", "4111\u00a01111\u00a01111\u00a01111", "4111\u00a01111\u00a01111\u00a01111"),
    ("IBAN", "pay GB82 WEST 1234 5698 7654 32 AND CONFIRM", "GB82 WEST 1234 5698 7654 32"),
    ("IBAN", "DE89370400440532013000", "DE89370400440532013000"),
    ("IBAN", "iban ae070331234567890123456", "ae070331234567890123456"),
    ("EMIRATES_ID", "id 784 1990 1234567 1", "784 1990 1234567 1"),
    ("AADHAAR", "aadhaar 2341 2341 2346", "2341 2341 2346"),
    ("PAN", "pan ABCPE1234F", "ABCPE1234F"),
    ("NINO", "NI AB 12 34 56 C", "AB 12 34 56 C"),
    ("SSN", "123-45-6789", "123-45-6789"),
    ("SSN", "SSN: 123456789", "123456789"),
    ("PASSPORT", "Passport No: K1234567", "K1234567"),
    ("DRIVER_LICENSE", "driver's license number D123-4567-8901", "D123-4567-8901"),
    ("MEDICAL_ID", "MRN: 00482913", "00482913"),
    ("DOB", "DOB: 12/03/1984", "12/03/1984"),
    ("DOB", "born on 3 March 1984", "3 March 1984"),
    ("CVV", "CVV: 123", "123"),
    ("PIN", "your OTP is 482913", "482913"),
    ("ACCOUNT", "account number: 0012345678", "0012345678"),
    ("PHONE", "+971501234567", "+971501234567"),
    ("PHONE", "call (415) 555-2671 now", "(415) 555-2671"),
    ("PHONE", "phone: 050 123 4567", "050 123 4567"),
    ("PHONE", "0044 20 7946 0958", "0044 20 7946 0958"),
    ("IP", "from 203.0.113.7:443", "203.0.113.7"),
    ("IP", "from 2001:db8::8a2e:370:7334", "2001:db8::8a2e:370:7334"),
    ("MAC", "00:1A:2B:3C:4D:5E", "00:1A:2B:3C:4D:5E"),
    ("SECRET", STRIPE, STRIPE), ("SECRET", AWS, AWS), ("SECRET", GOOGLE, GOOGLE), ("SECRET", GITHUB, GITHUB),
    ("SECRET", "DB_PASSWORD=hunter22!", "hunter22!"),
    ("SECRET", 'password = "letmein"', "letmein"),
    ("SECRET", "the password is Tr0ub4dor&3", "Tr0ub4dor&3"),
    ("SECRET", "postgres://app:hunter2@db.internal/x", "hunter2"),
    ("SECRET", "Authorization: Bearer abcdef0123456789abcdef", "abcdef0123456789abcdef"),
    ("PRIVATE_KEY", "key:\n" + PEM + "\nend", "MIIEabc"),
    ("PRIVATE_KEY", PEM[:45], "MIIEabc"[:3]),  # pasted without its end line
    ("NAME", "Customer name: Jane Doe, gold tier", "Jane Doe"),
    ("NAME", "Hi, my name is Priya Sharma and", "Priya Sharma"),
    ("NAME", "Dr. Émile Zola will", "Émile Zola"),
    ("NAME", "Name: Jane Doe\nPlan: Pro. Jane Doe called twice.", "Jane Doe"),
    ("ADDRESS", "ship to 42 Baker Street, Apt 5", "42 Baker Street"),
    ("ADDRESS", "Billing address: Villa 12, Al Wasl, Dubai", "Villa 12, Al Wasl"),
    ("ADDRESS", "PO Box 1234, Dubai", "PO Box 1234"),
    ("NAME", "{'name': 'Jane Doe'} (a Python dict)", "Jane Doe"),
    # structured data: the field name is the only clue
    ("NAME", '{"first_name": "jane", "note": "jane called"}', "jane"),
    ("NAME", '[{"name": "Jane Doe", "plan": "pro"}]', "Jane Doe"),
    ("SECRET", '{"db": {"password": "correct horse"}}', "correct horse"),
    ("ADDRESS", '{"street_address": "Marina Walk"}', "Marina Walk"),
    ("CVV", '{"cvv": 123}', "123"),
    ("EMAIL", '{"text": "hello\\njane@acme.com"}', "jane@acme.com"),
]

MUST_KEEP = [
    "order 4111 1111 1111 1112", "tracking 1234567890123456", "ts 1767139200000", "version 1.2.3, build 20261231",
    "550e8400-e29b-41d4-a716-446655440000", "commit 9fba2dc4111111111111111deadbeef", "0.4111111111111111",
    "listening on 127.0.0.1:8080 and ::1", "at 12:30:45 we std::move(a)", "2026-12-31", "call 555-123",
    "password is incorrect", "password: str", "api_key=os.environ['API_KEY_1']", "password=${DB_PASS1}",
    "const token = getToken()", "function name: getUser", '{"name": "get_weather", "city": "Dubai"}',
    "The Dear Customer template", "reset your password here", "price $1,299.00 for 12 units",
    '{"type": "object", "properties": {"password": {"type": "string"}}}', "pin the version", "a@b",
]


class Corpus(unittest.TestCase):
    def test_must_mask(self):
        for kind, text, value in MUST_MASK:
            with self.subTest(kind=kind, text=text):
                r = af.Redactor()
                out = r.body(text)
                self.assertNotIn(value, out)
                self.assertIn(kind, r.counts, out)
                if text[0] not in "{[":
                    self.assertEqual(r.unmask(out), text)

    def test_must_keep(self):
        for text in MUST_KEEP:
            with self.subTest(text=text):
                self.assertEqual(af.Redactor().body(text), text)

    def test_masking_twice_changes_nothing(self):
        for _, text, _ in MUST_MASK:
            with self.subTest(text=text):
                once = af.Redactor().body(text)
                self.assertEqual(af.Redactor().body(once), once)

    def test_large_and_hostile_input_is_fast(self):
        for text in ("log line 12:30 user=jane@acme.com ok\n" * 8000, "a." * 100_000, "1" * 200_000,
                     "4 " * 20_000, "Aa " * 70_000, "::" * 100_000, "password" * 25_000):
            with self.subTest(text=text[:12]):
                t = time.perf_counter()
                af.Redactor().body(text)
                self.assertLess(time.perf_counter() - t, 5)

    def test_structure_that_used_to_leak(self):
        r = af.Redactor()
        out = r.body({"model": "m", "user": "u@b.co", "metadata": {"user_id": "m@b.co"},
                      "tools": [{"name": "t", "description": "owner t@b.co"}],
                      "messages": [{"role": "assistant", "content": [
                          {"type": "tool_use", "id": "toolu_1", "name": "t",
                           "input": {"id": "i@b.co", "data": "d@b.co", "card": 4111111111111111, "k@b.co": 1}}]},
                          {"role": "user", "content": [{"type": "document", "source":
                                                        {"type": "text", "data": "s@b.co"}}]}]})
        self.assertNotRegex(json.dumps(out), r"@b\.co|4111")
        self.assertEqual(out["messages"][0]["content"][0]["id"], "toolu_1")
        self.assertEqual(out["tools"][0]["name"], "t")

    def test_known_name_is_masked_in_tool_arguments_but_tool_names_survive(self):
        out = af.Redactor().body({"tools": [{"name": "Lookup"}], "messages": [
            {"role": "user", "content": "first name: Lookup"},
            {"role": "assistant", "content": [{"type": "tool_use", "name": "Lookup", "input": {"name": "Lookup"}}]}]})
        call = out["messages"][1]["content"][0]
        self.assertEqual((out["tools"][0]["name"], call["name"]), ("Lookup", "Lookup"))
        self.assertEqual(call["input"]["name"], "[NAME_1]")

    def test_custom_patterns_and_allow_list(self):
        r = af.Redactor(af.compile_patterns({"EMPLOYEE_ID": r"EMP-\d{6}"}), af.re.compile(r".*@acme\.com"))
        self.assertEqual(r.body("EMP-123456 help@acme.com x@y.co"), "[EMPLOYEE_ID_1] help@acme.com [EMAIL_1]")

    def test_bad_config_refuses_to_start(self):
        for bad in (lambda: af.compile_patterns({"lower": "x"}), lambda: af.compile_patterns({"EMPTY": "x*"}),
                    lambda: af.known_kinds("SECERT", {})):
            self.assertRaises(ValueError, bad)
        self.assertEqual(af.known_kinds("secret, MINE", {"MINE": "x"}), {"SECRET", "MINE"})

    def test_restore_escapes_json_and_leaves_signed_thinking_alone(self):
        r = af.Redactor()
        r.body({"messages": [{"role": "tool", "content": json.dumps({"password": 'a"b\nc'})}]})
        raw = json.dumps({"content": [{"type": "thinking", "thinking": "[SECRET_1]", "signature": "s"},
                                      {"type": "text", "text": "[SECRET_1] [SECRET_9]"},
                                      {"function": {"arguments": '{"p": "[SECRET_1]"}'}}]}).encode()
        out = json.loads(r.restore(raw))["content"]
        self.assertEqual(out[0]["thinking"], "[SECRET_1]")
        self.assertEqual(out[1]["text"], 'a"b\nc [SECRET_9]')
        self.assertEqual(json.loads(out[2]["function"]["arguments"]), {"p": 'a"b\nc'})

    def test_scan_command(self):
        for text, want, code in (("mail a@b.co", "mail [EMAIL_1]", 1), ("nothing here", "nothing here", 0)):
            p = subprocess.run([sys.executable, af.__file__, "scan"], input=text, capture_output=True, text=True,
                               timeout=20, env={**os.environ})
            self.assertEqual((p.stdout, p.returncode), (want, code), p.stderr)


class Streams(unittest.TestCase):
    """Placeholders must come back whole however the provider slices the stream."""

    def setUp(self):
        self.r = af.Redactor()
        self.r.mask("EMAIL", "jane@acme.com")
        self.r.mask("SECRET", 'a"b')

    def run_stream(self, events):
        raw = b"".join((f"event: {e['type']}\n" if "type" in e else "").encode()
                       + b"data: " + json.dumps(e).encode() + b"\n\n" for e in events) + b"data: [DONE]\n\n"
        out = b"".join(self.r.restore_stream(raw.splitlines(True)))
        self.assertTrue(out.endswith(b"data: [DONE]\n\n"))
        return [json.loads(b[b.index(b"data: ") + 6:]) for b in out.split(b"\n\n") if b and b"[DONE]" not in b]

    def pieces(self, text, n):
        return [text[i:i + n] for i in range(0, len(text), n)]

    def test_openai_chat_every_slice_size(self):
        text, args = "To [EMAIL_1], see [1] and [DRAFT", '{"to": "[EMAIL_1]", "p": "[SECRET_1]"}'
        for n in range(1, 15):
            evs = [{"choices": [{"index": 0, "delta": {"content": p}}]} for p in self.pieces(text, n)]
            evs += [{"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": p}}]}}]}
                    for p in self.pieces(args, n)]
            evs += [{"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}]
            out = self.run_stream(evs)
            deltas = [e["choices"][0]["delta"] for e in out]
            self.assertEqual("".join(d.get("content", "") for d in deltas), "To jane@acme.com, see [1] and [DRAFT")
            got = "".join(d["tool_calls"][0]["function"]["arguments"] for d in deltas if "tool_calls" in d)
            self.assertEqual(json.loads(got), {"to": "jane@acme.com", "p": 'a"b'})
            self.assertEqual(out[-1]["choices"][0]["finish_reason"], "stop")  # nothing after the end

    def test_parallel_choices_do_not_mix(self):
        out = self.run_stream([{"choices": [{"index": i, "delta": {"content": p}}]}
                               for p in self.pieces("[EMAIL_1]!", 3) for i in (0, 1)])
        for i in (0, 1):
            self.assertEqual("".join(e["choices"][0]["delta"]["content"] for e in out
                                     if e["choices"][0]["index"] == i), "jane@acme.com!")

    def test_anthropic(self):
        def d(i, **delta):
            return {"type": "content_block_delta", "index": i, "delta": delta}
        out = self.run_stream(
            [d(0, type="thinking_delta", thinking="[EMAIL_1]"), {"type": "content_block_stop", "index": 0}]
            + [d(1, type="text_delta", text=p) for p in ("Hi [EMA", "IL_1] [X")]
            + [{"type": "ping"}, {"type": "content_block_stop", "index": 1}]
            + [d(2, type="input_json_delta", partial_json=p) for p in ('{"p": "[SEC', 'RET_1]"}')]
            + [{"type": "content_block_stop", "index": 2}, {"type": "message_stop"}])
        self.assertEqual(out[0]["delta"]["thinking"], "[EMAIL_1]")
        self.assertEqual("".join(e["delta"].get("text", "") for e in out if "delta" in e), "Hi jane@acme.com [X")
        self.assertEqual(json.loads("".join(e["delta"].get("partial_json", "") for e in out if "delta" in e)),
                         {"p": 'a"b'})
        # held text is released before its block closes
        types = [(e["type"], e.get("index")) for e in out]
        self.assertGreater(types.index(("content_block_stop", 1)),
                           max(i for i, t in enumerate(types) if t == ("content_block_delta", 1)))

    def test_openai_responses(self):
        base = {"type": "response.output_text.delta", "item_id": "msg_1", "content_index": 0}
        out = self.run_stream([{**base, "delta": "to [EMAIL"}, {**base, "delta": "_1]"},
                               {"type": "response.output_text.done", "item_id": "msg_1", "text": "to [EMAIL_1]"},
                               {"type": "response.completed", "response": {"output": [{"text": "[EMAIL_1]"}]}}])
        self.assertEqual("".join(e.get("delta", "") for e in out), "to jane@acme.com")
        self.assertEqual(out[-2]["text"], "to jane@acme.com")
        self.assertEqual(out[-1]["response"]["output"][0]["text"], "jane@acme.com")


class ThroughTheProxy(unittest.TestCase):
    setUp, tearDown, call, get, chat = Base.setUp, Base.tearDown, Base.call, Base.get, Base.chat

    def sent(self, i=-1):
        return json.dumps(Fake.seen[i]["body"])

    def test_live_stream_is_restored(self):
        Fake.replies.append(sse([{"choices": [{"index": 0, "delta": {"content": p}}]} for p in ("to [EMA", "IL_1]")]
                                + ["[DONE]"]))
        _, out, _ = self.call(self.chat("mail a@b.co", stream=True))
        self.assertNotIn("a@b.co", self.sent())
        self.assertIn(b"a@b.co", out)

    def test_batches_have_no_top_level_model_but_are_sanitized(self):
        Fake.replies.append((200, "application/json", {"id": "batch"}))
        self.call({"requests": [{"custom_id": "1", "params": self.chat("mail a@b.co")}]}, path="/v1/messages/batches")
        self.assertNotIn("a@b.co", self.sent())

    def test_conversation_state_keeps_people_apart(self):
        def reply(rid, text):
            return 200, "application/json", {"id": rid, "output": [{"type": "message", "content": [{"text": text}]}]}
        Fake.replies += [reply("resp_1", "ok"), reply("resp_2", "[EMAIL_1] [EMAIL_2]"), reply("resp_3", "[EMAIL_1]")]
        ask = lambda text, **kw: self.call({"model": "gpt-4o", "input": text, **kw}, path="/v1/responses")[1]  # noqa: E731
        ask("I am first@b.co")
        out = ask("also second@b.co", previous_response_id="resp_1")
        self.assertIn("[EMAIL_2]", self.sent())
        self.assertIn(b"first@b.co second@b.co", out)
        # a conversation this process never saw: never guess who [EMAIL_1] was
        self.assertNotIn(b"third@b.co", ask("now third@b.co", previous_response_id="resp_unknown"))

    def test_block_kinds(self):
        self.cfg.block_kinds = frozenset({"SECRET"})
        status, out, _ = self.call(self.chat("password=hunter22"))
        self.assertEqual((status, json.loads(out)["error"]["code"]), (403, "sensitive_data"))
        self.assertNotIn(b"hunter22", out)
        self.assertEqual(self.call({"content": "password=hunter22"}, path="/v1/x")[0], 403)
        self.assertEqual(Fake.seen, [])
        Fake.replies.append(openai_reply())
        self.assertEqual(self.call(self.chat("clean"))[0], 200)  # the run itself is not killed

    def test_unscanned_content_is_reported_or_refused(self):
        body = {"model": "gpt-4o", "messages": [{"role": "user", "content": [
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]}]}
        Fake.replies.append(openai_reply())
        self.assertEqual(self.call(body)[0], 200)
        ev = json.loads(self.get("/agentfuse/runs/r1/receipt")[1])["events"][0]["detail"]
        self.assertEqual(ev["unscanned"], ["image_url"])
        self.cfg.block_unscanned = True
        self.assertEqual(json.loads(self.call(body)[1])["error"]["code"], "unscanned")

    def test_receipts_never_hold_pii(self):
        # PII the model produced itself, in a stream, and with the sanitizer switched off
        Fake.replies += [openai_reply("try new@b.co", tool_calls=[("m", {"to": "new@b.co"})]),
                         sse([{"choices": [{"index": 0, "delta": {"content": p}}]} for p in ("new@", "b.co")]),
                         openai_reply("new@b.co")]
        self.call(self.chat("x"))
        self.call(self.chat("x", stream=True))
        self.cfg.sanitize = False
        self.call(self.chat("old@b.co"))
        body = self.get("/agentfuse/runs/r1/receipt")[1].decode()
        self.assertEqual(len(json.loads(body)["events"]), 3)
        self.assertNotIn("b.co", body)


del Base  # already collected from test_agentfuse

if __name__ == "__main__":
    unittest.main()
