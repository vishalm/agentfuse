"""AgentFuse: a zero-dependency fuse between your AI agent and the LLM API.

Point your OpenAI or Anthropic SDK's base URL at this proxy and every call gets:
  1. PII sanitizer   - emails, cards, IBANs, phones, IDs, secrets are replaced with
                       placeholders before leaving your network, restored on the way back.
  2. Budget kill     - a run is cut off once it spends more than AGENTFUSE_MAX_USD_PER_RUN.
  3. Loop kill       - a run is cut off when the model repeats the same tool call N times.
  4. Approval gate   - calls to tools in AGENTFUSE_GATED_TOOLS pause until a human approves.
  5. Receipts        - every call is written to a hash-chained SQLite log.

Stdlib only. Run: python agentfuse.py
"""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import re
import secrets
import signal
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote

# USD per 1M tokens (input, output). Longest model-name prefix wins.
# Override or extend with AGENTFUSE_PRICES='{"my-model": [1, 2]}'.
PRICES = {
    "claude-fable-5-2": (8, 40), "claude-fable-5": (10, 50), "claude-mythos-5": (10, 50),
    "claude-opus-5-5": (4, 20), "claude-opus-5": (5, 25), "claude-opus-4": (5, 25),
    "claude-sonnet-5": (2, 10), "claude-sonnet-4": (3, 15),
    "claude-haiku-5-5": (0.1, 0.5), "claude-haiku-4-5": (1, 5),
    "gpt-5": (1.25, 10), "gpt-5-mini": (0.25, 2), "gpt-5-nano": (0.05, 0.4),
    "gpt-4.1": (2, 8), "gpt-4.1-mini": (0.4, 1.6), "gpt-4.1-nano": (0.1, 0.4),
    "gpt-4o": (2.5, 10), "gpt-4o-mini": (0.15, 0.6), "o3": (2, 8), "o4-mini": (1.1, 4.4),
}
UNKNOWN_PRICE = (15, 75)  # fail safe: unknown models are priced high, never free

HOP_HEADERS = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade",
               "proxy-authorization", "proxy-authenticate", "host", "content-length",
               "accept-encoding", "content-encoding"}


def log(event: str, **kw) -> None:
    print(json.dumps({"ts": round(time.time(), 3), "event": event, **kw}), flush=True)


@dataclass
class Config:
    openai_url: str = "https://api.openai.com"
    anthropic_url: str = "https://api.anthropic.com"
    max_usd_per_run: float = 5.0
    loop_limit: int = 3
    gated_tools: frozenset = frozenset()
    approval_timeout: float = 300
    webhook_url: str = ""
    public_url: str = "http://localhost:8787"
    db_path: str = "agentfuse.db"
    admin_token: str = ""
    sanitize: bool = True
    prices: dict = field(default_factory=lambda: dict(PRICES))

    @classmethod
    def from_env(cls) -> "Config":
        e = lambda k, d: os.environ.get(f"AGENTFUSE_{k}") or d  # noqa: E731
        prices = dict(PRICES)
        prices.update({k: tuple(v) for k, v in json.loads(e("PRICES", "{}")).items()})
        return cls(
            openai_url=e("OPENAI_URL", cls.openai_url).rstrip("/"),
            anthropic_url=e("ANTHROPIC_URL", cls.anthropic_url).rstrip("/"),
            max_usd_per_run=float(e("MAX_USD_PER_RUN", cls.max_usd_per_run)),
            loop_limit=int(e("LOOP_LIMIT", cls.loop_limit)),
            gated_tools=frozenset(t.strip() for t in e("GATED_TOOLS", "").split(",") if t.strip()),
            approval_timeout=float(e("APPROVAL_TIMEOUT", cls.approval_timeout)),
            webhook_url=e("WEBHOOK_URL", ""),
            public_url=e("PUBLIC_URL", cls.public_url).rstrip("/"),
            db_path=e("DB", cls.db_path),
            admin_token=e("ADMIN_TOKEN", ""),
            sanitize=e("SANITIZE", "on").lower() not in ("off", "0", "false", "no"),
            prices=prices,
        )


# ---------------------------------------------------------------- sanitizer

def _luhn(s: str) -> bool:
    digits = [int(c) for c in s if c.isdigit()]
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return 13 <= len(digits) <= 19 and digits[0] in (2, 3, 4, 5, 6) and total % 10 == 0  # real networks start 2-6


def _iban(s: str) -> bool:
    s = s.replace(" ", "")
    n = "".join(str(int(c, 36)) for c in s[4:] + s[:4])
    return int(n) % 97 == 1


# Order matters: specific patterns run before generic ones.
PII = [(kind, re.compile(rx), check) for kind, rx, check in [
    ("SECRET", r"\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,})", None),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}", None),
    ("EMAIL", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b", None),
    ("IBAN", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", _iban),
    ("EMIRATES_ID", r"\b784-?\d{4}-?\d{7}-?\d\b", None),
    ("CARD", r"\b\d(?:[ -]?\d){12,18}\b", _luhn),
    ("SSN", r"\b\d{3}-\d{2}-\d{4}\b", None),
    ("PHONE", r"(?<![\w+])\+\d{1,3}[ .-]?\(?\d{1,4}\)?(?:[ .-]?\d{2,4}){2,4}\b", None),
    ("IP", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", None),
]]
# Keys whose values must reach the provider byte-for-byte (ids, images, signed thinking).
SKIP_KEYS = {"id", "tool_call_id", "tool_use_id", "source", "image_url", "signature", "data"}
SANITIZED_FIELDS = ("messages", "system", "input", "instructions", "prompt")


class Redactor:
    """Swaps PII for stable placeholders ([EMAIL_1]) and can swap them back."""

    def __init__(self) -> None:
        self.by_placeholder: dict[str, str] = {}
        self.by_value: dict[str, str] = {}
        self.counts: dict[str, int] = {}

    def text(self, s: str) -> str:
        for kind, rx, check in PII:
            def repl(m, kind=kind, check=check):
                v = m.group(0)
                if check and not check(v):
                    return v
                if v not in self.by_value:
                    self.counts[kind] = self.counts.get(kind, 0) + 1
                    ph = f"[{kind}_{self.counts[kind]}]"
                    self.by_value[v], self.by_placeholder[ph] = ph, v
                return self.by_value[v]
            s = rx.sub(repl, s)
        return s

    def walk(self, o):
        if isinstance(o, str):
            return self.text(o)
        if isinstance(o, list):
            return [self.walk(x) for x in o]
        if isinstance(o, dict):
            if o.get("type") in ("thinking", "redacted_thinking"):
                return o  # signed by the provider; editing breaks the signature
            return {k: v if k in SKIP_KEYS else self.walk(v) for k, v in o.items()}
        return o

    def body(self, body: dict) -> dict:
        return {k: self.walk(v) if k in SANITIZED_FIELDS else v for k, v in body.items()}

    def restore(self, raw: bytes) -> bytes:
        if not self.by_placeholder:
            return raw
        s = raw.decode("utf-8", errors="replace")
        for ph, v in self.by_placeholder.items():
            s = s.replace(ph, json.dumps(v)[1:-1])  # JSON-escape the original
        return s.encode()


# ---------------------------------------------------------- response parsing

def _canon(args) -> str:
    if isinstance(args, str):
        try:
            args = json.loads(args or "{}")
        except ValueError:
            return args
    return json.dumps(args, sort_keys=True, separators=(",", ":"))


def find_calls(o) -> list[tuple[str, str]]:
    """Every tool call (name, canonical args) in an OpenAI or Anthropic payload."""
    out: list[tuple[str, str]] = []
    if isinstance(o, list):
        for x in o:
            out += find_calls(x)
    elif isinstance(o, dict):
        f = o.get("function")
        if isinstance(f, dict) and "arguments" in f:                      # OpenAI chat
            out.append((f.get("name", ""), _canon(f["arguments"])))
        elif o.get("type") == "tool_use":                                 # Anthropic
            out.append((o.get("name", ""), _canon(o.get("input", {}))))
        elif o.get("type") == "function_call" and "arguments" in o:       # OpenAI responses
            out.append((o.get("name", ""), _canon(o["arguments"])))
        else:
            for v in o.values():
                out += find_calls(v)
    return out


def _merge_usage(acc: dict, u) -> None:
    if isinstance(u, dict):
        for k, v in u.items():
            if isinstance(v, (int, float)):
                acc[k] = max(acc.get(k, 0), v)


def inspect(raw: bytes, sse: bool) -> tuple[list[tuple[str, str]], dict]:
    """Tool calls and token usage from a JSON body or a folded SSE stream."""
    if not sse:
        try:
            body = json.loads(raw)
        except ValueError:
            return [], {}
        usage: dict = {}
        _merge_usage(usage, body.get("usage") if isinstance(body, dict) else None)
        return find_calls(body), usage
    calls: dict = {}
    usage = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if not line.startswith("data:"):
            continue
        try:
            ev = json.loads(line[5:])
        except ValueError:
            continue  # [DONE]
        if not isinstance(ev, dict):
            continue
        _merge_usage(usage, ev.get("usage"))
        _merge_usage(usage, (ev.get("message") or {}).get("usage"))
        for ch in ev.get("choices") or []:                                # OpenAI chat
            for tc in (ch.get("delta") or {}).get("tool_calls") or []:
                c = calls.setdefault(("o", ch.get("index", 0), tc.get("index", 0)), ["", ""])
                fn = tc.get("function") or {}
                c[0] += fn.get("name") or ""
                c[1] += fn.get("arguments") or ""
        t = ev.get("type")
        if t == "content_block_start" and ev["content_block"].get("type") == "tool_use":
            calls[("a", ev["index"])] = [ev["content_block"]["name"], ""]  # Anthropic
        elif t == "content_block_delta" and ev["delta"].get("type") == "input_json_delta":
            calls[("a", ev["index"])][1] += ev["delta"]["partial_json"]
        elif t == "response.completed":                                   # OpenAI responses
            _merge_usage(usage, ev["response"].get("usage"))
            calls.update({("r", i): [n, a] for i, (n, a) in enumerate(find_calls(ev["response"].get("output")))})
    return [(n, _canon(a)) for n, a in calls.values()], usage


def price_of(model: str, usage: dict, prices: dict) -> float:
    best = max((k for k in prices if model.startswith(k)), key=len, default=None)
    pin, pout = prices[best] if best else UNKNOWN_PRICE
    tin = (usage.get("prompt_tokens") or usage.get("input_tokens", 0)) \
        + 1.25 * usage.get("cache_creation_input_tokens", 0) + 0.1 * usage.get("cache_read_input_tokens", 0)
    tout = usage.get("completion_tokens") or usage.get("output_tokens", 0)
    return (tin * pin + tout * pout) / 1_000_000


def max_repeat(calls: list) -> tuple[int, tuple | None]:
    counts: dict = {}
    for c in calls:
        counts[c] = counts.get(c, 0) + 1
    worst = max(counts, key=counts.get, default=None)
    return (counts[worst], worst) if worst else (0, None)


# -------------------------------------------------------------------- store

class Store:
    """SQLite for run spend, approvals and the hash-chained receipt log."""

    def __init__(self, path: str) -> None:
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.lock = threading.Lock()
        with self.lock:
            self.db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, spent REAL NOT NULL DEFAULT 0,
                    calls INTEGER NOT NULL DEFAULT 0, blocked_calls INTEGER NOT NULL DEFAULT 0,
                    saved REAL NOT NULL DEFAULT 0, killed TEXT);
                CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, run TEXT NOT NULL, ts REAL NOT NULL,
                    kind TEXT NOT NULL, detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS events_run ON events(run);
                CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, run TEXT NOT NULL, calls TEXT NOT NULL,
                    status TEXT NOT NULL, ts REAL NOT NULL, decided_ts REAL, decided_by TEXT);
            """)

    def q(self, sql: str, *args):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def run(self, run_id: str) -> dict:
        self.q("INSERT OR IGNORE INTO runs(id) VALUES (?)", run_id)
        spent, calls, blocked, saved, killed = self.q(
            "SELECT spent, calls, blocked_calls, saved, killed FROM runs WHERE id=?", run_id)[0]
        return {"spent": spent, "calls": calls, "blocked_calls": blocked, "saved": saved, "killed": killed}

    def charge(self, run_id: str, usd: float) -> float:
        self.q("UPDATE runs SET spent = spent + ?, calls = calls + 1 WHERE id=?", usd, run_id)
        return self.q("SELECT spent FROM runs WHERE id=?", run_id)[0][0]

    def kill(self, run_id: str, reason: str) -> None:
        self.q("UPDATE runs SET killed = COALESCE(killed, ?) WHERE id=?", reason, run_id)

    def count_block(self, run_id: str) -> None:
        # ponytail: "saved" = the run's average call cost per blocked call, a rough estimate
        self.q("UPDATE runs SET blocked_calls = blocked_calls + 1,"
               " saved = saved + CASE WHEN calls > 0 THEN spent / calls ELSE 0 END WHERE id=?", run_id)

    @staticmethod
    def _hash(prev: str, run: str, ts: float, kind: str, detail: str) -> str:
        return hashlib.sha256("\x1f".join([prev, run, repr(ts), kind, detail]).encode()).hexdigest()

    def record(self, run: str, kind: str, **detail) -> None:
        d = json.dumps(detail, sort_keys=True, default=str)
        ts = time.time()
        with self.lock:
            row = self.db.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row[0] if row else "0" * 64
            self.db.execute("INSERT INTO events(run, ts, kind, detail, prev, hash) VALUES (?,?,?,?,?,?)",
                            (run, ts, kind, d, prev, self._hash(prev, run, ts, kind, d)))

    def receipt(self, run: str) -> dict:
        rows = self.q("SELECT seq, ts, kind, detail, prev, hash FROM events WHERE run=? ORDER BY seq", run)
        intact = all(self._hash(p, run, ts, k, d) == h for _, ts, k, d, p, h in rows)
        return {"run": run, **self.run(run), "intact": intact,
                "events": [{"seq": s, "ts": ts, "kind": k, "detail": json.loads(d), "prev": p, "hash": h}
                           for s, ts, k, d, p, h in rows]}

    def verify_chain(self) -> bool:
        prev = "0" * 64
        for run, ts, k, d, p, h in self.q("SELECT run, ts, kind, detail, prev, hash FROM events ORDER BY seq"):
            if p != prev or self._hash(p, run, ts, k, d) != h:
                return False
            prev = h
        return True

    def stats(self) -> dict:
        (runs, spent, blocked, saved), = self.q(
            "SELECT COUNT(*), COALESCE(SUM(spent),0), COALESCE(SUM(blocked_calls),0), COALESCE(SUM(saved),0) FROM runs")
        killed = self.q("SELECT id, killed, spent FROM runs WHERE killed IS NOT NULL ORDER BY rowid DESC LIMIT 50")
        return {"runs": runs, "spent_usd": spent, "blocked_calls": blocked, "saved_usd_estimate": saved,
                "chain_intact": self.verify_chain(),
                "killed_runs": [{"run": r, "reason": k, "spent_usd": s} for r, k, s in killed]}

    def runs(self) -> list:
        rows = self.q("SELECT r.id, r.spent, r.calls, r.blocked_calls, r.saved, r.killed,"
                      " (SELECT MAX(ts) FROM events e WHERE e.run = r.id) AS last"
                      " FROM runs r ORDER BY last DESC LIMIT 200")
        return [dict(zip(("run", "spent_usd", "calls", "blocked_calls", "saved_usd", "killed", "last_ts"), r))
                for r in rows]

    def pending(self, max_age: float = float("inf")) -> list:
        # Older rows have no waiter left (timed out, or the process restarted mid-wait).
        return [{"id": i, "run": r, "calls": json.loads(c), "ts": ts} for i, r, c, ts in
                self.q("SELECT id, run, calls, ts FROM approvals WHERE status='pending' AND ts > ? ORDER BY ts",
                       time.time() - max_age)]

    def decide(self, aid: str, status: str, by: str) -> str | None:
        self.q("UPDATE approvals SET status=?, decided_ts=?, decided_by=? WHERE id=? AND status='pending'",
               status, time.time(), by, aid)
        row = self.q("SELECT status FROM approvals WHERE id=?", aid)
        return row[0][0] if row else None


# ------------------------------------------------------------------- server

def error_body(code: str, message: str) -> dict:
    # Shape readable by both the OpenAI and Anthropic SDKs (both read error.message).
    return {"type": "error", "error": {"type": "agentfuse_blocked", "code": code, "message": message}}


def notify(url: str, text: str) -> None:
    if not url:
        return
    try:  # Slack and Teams incoming webhooks both accept {"text": ...}
        req = urllib.request.Request(url, data=json.dumps({"text": text}).encode(),
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10).close()
    except (urllib.error.URLError, OSError) as e:
        log("webhook_failed", error=str(e))


APPROVE_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>AgentFuse approval</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:720px;margin:2rem auto;padding:0 16px;
background:#fafafa;color:#111}}pre{{background:#fff;border:1px solid #ddd;padding:12px;overflow:auto}}
button{{font:inherit;padding:.6rem 1.4rem;margin-right:.5rem;border:0;border-radius:6px;cursor:pointer}}
.ok{{background:#14804a;color:#fff}}.no{{background:#b42318;color:#fff}}</style></head><body>
<h1>Agent action needs approval</h1><p>Run <code>{run}</code> &middot; status <strong>{status}</strong></p>
<pre>{calls}</pre>{form}</body></html>"""
APPROVE_FORM = """<form method="post"><button class="ok" name="decision" value="approve">Approve</button>
<button class="no" name="decision" value="deny">Deny</button></form>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "AgentFuse"

    def log_message(self, *_):  # structured logs only
        pass

    @property
    def cfg(self) -> Config:
        return self.server.cfg

    @property
    def store(self) -> Store:
        return self.server.store

    def send(self, status: int, body: bytes, ctype="application/json", headers=()) -> None:
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status: int, obj) -> None:
        self.send(status, json.dumps(obj).encode())

    def admin_ok(self) -> bool:
        tok = self.cfg.admin_token
        if not tok:
            self.send_json(503, error_body("admin_disabled", "set AGENTFUSE_ADMIN_TOKEN to enable"))
            return False
        given = self.headers.get("Authorization", "").removeprefix("Bearer ")
        if not hmac.compare_digest(given.encode(), tok.encode()):
            self.send_json(401, error_body("unauthorized", "bad admin token"))
            return False
        return True

    # ---- routes
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/health":
            return self.send_json(200, {"ok": True})
        if path in ("/agentfuse", "/agentfuse/", "/agentfuse/dashboard"):
            return self.send(200, DASHBOARD, "text/html; charset=utf-8",
                             [("Cache-Control", "no-store"), ("X-Frame-Options", "DENY"),
                              ("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline';"
                               " script-src 'unsafe-inline'; img-src data:")])
        if path.startswith("/agentfuse/approve/"):
            return self.approval_page(path.rsplit("/", 1)[1])
        live = lambda: self.store.pending(self.cfg.approval_timeout)  # noqa: E731
        admin = {"/agentfuse/stats": lambda: {**self.store.stats(), "pending_approvals": len(live())},
                 "/agentfuse/runs": self.store.runs, "/agentfuse/approvals": live}
        if path in admin or (path.startswith("/agentfuse/runs/") and path.endswith("/receipt")):
            if self.admin_ok():
                run = unquote(path[len("/agentfuse/runs/"):-len("/receipt")]) if path not in admin else None
                self.send_json(200, admin[path]() if run is None else self.store.receipt(run))
            return
        self.proxy()

    def do_POST(self):
        path = self.path.split("?")[0]
        if path.startswith("/agentfuse/approve/"):
            return self.approval_post(path.rsplit("/", 1)[1])
        self.proxy()

    do_PUT = do_DELETE = do_PATCH = do_POST

    # ---- approvals
    def approval_page(self, aid: str) -> None:
        row = self.store.q("SELECT run, calls, status FROM approvals WHERE id=?", aid)
        if not row:
            return self.send(404, b"not found", "text/plain")
        run, calls, status = row[0]
        pretty = json.dumps(json.loads(calls), indent=2)
        page = APPROVE_PAGE.format(run=html.escape(run), status=html.escape(status), calls=html.escape(pretty),
                                   form=APPROVE_FORM if status == "pending" else "")
        self.send(200, page.encode(), "text/html; charset=utf-8")

    def approval_post(self, aid: str) -> None:
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        decision = (form.get("decision") or [""])[0]
        if decision not in ("approve", "deny"):
            return self.send(400, b"decision must be approve or deny", "text/plain")
        status = self.store.decide(aid, "approved" if decision == "approve" else "denied",
                                   self.client_address[0])
        if status is None:
            return self.send(404, b"not found", "text/plain")
        log("approval_decided", approval=aid, status=status, by=self.client_address[0])
        self.approval_page(aid)

    def await_approval(self, run: str, calls: list) -> str:
        aid = secrets.token_urlsafe(18)
        shown = [{"tool": n, "args": json.loads(a) if a.startswith(("{", "[")) else a} for n, a in calls]
        self.store.q("INSERT INTO approvals(id, run, calls, status, ts) VALUES (?,?,?,'pending',?)",
                     aid, run, json.dumps(shown), time.time())
        url = f"{self.cfg.public_url}/agentfuse/approve/{aid}"
        names = ", ".join(sorted({n for n, _ in calls}))
        log("approval_needed", run=run, tools=names, url=url)
        # Only tool names leave the box; arguments stay on the approval page.
        notify(self.cfg.webhook_url, f"AgentFuse: run {run} wants to call {names}. Approve or deny: {url}")
        deadline = time.monotonic() + self.cfg.approval_timeout
        while time.monotonic() < deadline:
            status = self.store.q("SELECT status FROM approvals WHERE id=?", aid)[0][0]
            if status != "pending":
                return status
            time.sleep(0.25)
        return self.store.decide(aid, "expired", "timeout")

    # ---- proxy
    def block(self, run: str, code: str, message: str) -> None:
        self.store.count_block(run)
        self.store.record(run, "blocked", reason=code, message=message)
        log("blocked", run=run, reason=code, message=message)
        self.send_json(403, error_body(code, message))

    def forward_headers(self) -> dict:
        h = {k: v for k, v in self.headers.items()
             if k.lower() not in HOP_HEADERS and not k.lower().startswith("x-agentfuse-")}
        h["Accept-Encoding"] = "identity"
        return h

    def proxy(self) -> None:
        cfg, store = self.cfg, self.store
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        anthropic = self.path.startswith("/v1/messages")
        upstream = (cfg.anthropic_url if anthropic else cfg.openai_url) + self.path
        try:
            body = json.loads(raw) if raw else None
        except ValueError:
            body = None
        if not isinstance(body, dict) or "model" not in body:  # models list, files, etc.
            return self.relay(upstream, raw or None)

        msgs = body.get("messages") or body.get("input")
        first = msgs[:1] if isinstance(msgs, list) else msgs
        run = self.headers.get("X-AgentFuse-Run") or "auto-" + hashlib.sha256(
            json.dumps([body.get("model"), body.get("system"), first], sort_keys=True, default=str).encode()
        ).hexdigest()[:16]
        state = store.run(run)

        # 1. pre-flight gates
        if state["killed"]:
            return self.block(run, state["killed"], f"run {run} was stopped earlier: {state['killed']}")
        if state["spent"] >= cfg.max_usd_per_run:
            store.kill(run, "budget")
            return self.block(run, "budget", f"run spent ${state['spent']:.4f}, cap ${cfg.max_usd_per_run}")
        red = Redactor()
        if cfg.sanitize:  # before loop checks, so history and responses compare in placeholder form
            body = red.body(body)
        history = find_calls(body.get("messages") or body.get("input"))
        n, worst = max_repeat(history)
        if n >= cfg.loop_limit:
            store.kill(run, "loop")
            return self.block(run, "loop", f"tool call {worst[0]} repeated {n} times with identical arguments")

        # 2. forward
        stream = bool(body.get("stream"))
        if stream and not anthropic and self.path.startswith("/v1/chat/completions"):
            body.setdefault("stream_options", {})["include_usage"] = True  # needed to meter streams
        declared = {t.get("name") or (t.get("function") or {}).get("name") for t in body.get("tools") or []}
        buffer = not stream or bool(declared & cfg.gated_tools)
        data = json.dumps(body).encode()
        req = urllib.request.Request(upstream, data=data, method=self.command, headers=self.forward_headers())
        try:
            resp = urllib.request.urlopen(req, timeout=600)
        except urllib.error.HTTPError as e:
            resp = e
        except (urllib.error.URLError, OSError) as e:
            return self.send_json(502, error_body("upstream_unreachable", str(getattr(e, "reason", e))))

        status = resp.status
        out_headers = [(k, v) for k, v in resp.headers.items() if k.lower() not in HOP_HEADERS | {"content-type"}]
        ctype = resp.headers.get("Content-Type", "application/json")
        sse = "text/event-stream" in ctype
        if buffer or status >= 400:
            out = resp.read()
        else:  # live stream: forward as it arrives, keep a copy for metering
            self.send_response(status)
            for k, v in out_headers + [("Content-Type", ctype)]:
                self.send_header(k, v)
            self.end_headers()
            chunks = []
            for line in resp:
                chunks.append(line)
                self.wfile.write(line)
                self.wfile.flush()
            out = b"".join(chunks)
        resp.close()

        # 3. meter
        calls, usage = inspect(out, sse) if status < 400 else ([], {})
        estimated = status < 400 and not usage
        if estimated:  # fail safe: no usage reported means we estimate, never assume free
            usage = {"input_tokens": len(data) // 4, "output_tokens": len(out) // 4}
        usd = price_of(body["model"], usage, cfg.prices) if status < 400 else 0.0
        spent = store.charge(run, usd)
        decision = "allowed"
        if spent >= cfg.max_usd_per_run:
            store.kill(run, "budget")
        n, worst = max_repeat(history + calls)
        gated = [c for c in calls if c[0] in cfg.gated_tools]

        if buffer and status < 400:
            if n >= cfg.loop_limit:
                decision = "loop"
            elif gated:
                verdict = self.await_approval(run, gated)
                decision = "allowed" if verdict == "approved" else f"approval_{verdict}"
        elif n >= cfg.loop_limit:  # already streamed; stop the next call instead
            store.kill(run, "loop")

        store.record(run, "call", path=self.path, model=body["model"], status=status, usd=round(usd, 6),
                     spent=round(spent, 6), usage=usage, usage_estimated=estimated, decision=decision,
                     tool_calls=[{"tool": nm, "args": a} for nm, a in calls], redacted=sorted(red.counts),
                     request=body, response=out.decode("utf-8", errors="replace"))
        log("call", run=run, model=body["model"], status=status, usd=round(usd, 6),
            spent=round(spent, 6), decision=decision, redacted=red.counts)

        if not buffer and status < 400:
            return
        if decision == "loop":
            store.kill(run, "loop")
            return self.block(run, "loop", f"tool call {worst[0]} repeated {n} times with identical arguments")
        if decision.startswith("approval_"):
            return self.block(run, decision, f"human approval for {gated[0][0]} was {decision[9:]}")
        # ponytail: placeholders are restored only in buffered bodies; live streams keep [EMAIL_1] tokens
        # because a placeholder can be split across SSE deltas. Rebuild the stream if that matters.
        self.send(status, red.restore(out) if not sse else out, ctype, out_headers)

    def relay(self, url: str, data: bytes | None) -> None:
        req = urllib.request.Request(url, data=data, method=self.command, headers=self.forward_headers())
        try:
            resp = urllib.request.urlopen(req, timeout=600)
        except urllib.error.HTTPError as e:
            resp = e
        except (urllib.error.URLError, OSError) as e:
            return self.send_json(502, error_body("upstream_unreachable", str(getattr(e, "reason", e))))
        out = resp.read()
        resp.close()
        self.send(resp.status, out, resp.headers.get("Content-Type", "application/json"),
                  [(k, v) for k, v in resp.headers.items() if k.lower() not in HOP_HEADERS | {"content-type"}])


DASHBOARD = (Path(__file__).with_name("dashboard.html")).read_bytes()


def make_server(cfg: Config, addr: tuple[str, int]) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(addr, Handler)
    srv.daemon_threads = True
    srv.cfg, srv.store = cfg, Store(cfg.db_path)
    return srv


def main() -> None:
    cfg = Config.from_env()
    host, port = os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8787"))
    srv = make_server(cfg, (host, port))
    if not cfg.admin_token:
        log("warning", message="AGENTFUSE_ADMIN_TOKEN not set: receipts and stats endpoints are disabled")
    elif cfg.admin_token.startswith("change-me"):
        log("warning", message="DEFAULT ADMIN TOKEN IN USE: set AGENTFUSE_ADMIN_TOKEN before exposing this proxy")
    if not cfg.sanitize:
        log("warning", message="PII sanitizer is OFF: prompts leave this network unredacted")
    log("started", host=host, port=port, max_usd_per_run=cfg.max_usd_per_run, loop_limit=cfg.loop_limit,
        gated_tools=sorted(cfg.gated_tools), webhook=bool(cfg.webhook_url), sanitize=cfg.sanitize)
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=srv.shutdown).start())
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    srv.server_close()
    log("stopped")


if __name__ == "__main__":
    main()
