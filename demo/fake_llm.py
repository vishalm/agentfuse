"""Fake OpenAI-compatible provider for the AgentFuse demo. It never calls a real API.

GET /last returns the last request body it received, so the demo can show
exactly what left your network.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LAST = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(LAST)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        LAST.clear()
        LAST.update(body)
        text = json.dumps(body["messages"])
        msg, usage = {"role": "assistant", "content": "Ticket logged."}, (1200, 300)
        if "refund" in text:
            msg = tool("issue_refund", {"order": "A-1009", "amount": 480, "email": "[EMAIL_1]"})
        elif "competitor" in text:
            msg = tool("web_search", {"q": "competitor pricing"})
        elif "summarize" in text:
            usage = (3_000_000, 200_000)  # a very large prompt
        self.reply({"choices": [{"index": 0, "message": msg}],
                    "usage": {"prompt_tokens": usage[0], "completion_tokens": usage[1]}})


def tool(name, args):
    return {"role": "assistant", "content": None, "tool_calls": [
        {"id": "call_1", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]}


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9911), Handler).serve_forever()
