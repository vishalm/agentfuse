# Contributing to AgentFuse

Thanks for helping. AgentFuse stays small on purpose, so a few ground rules:

- **Zero runtime dependencies.** `agentfuse.py` uses only the Python standard library. CI enforces this.
- **Every behaviour change comes with a test** in `test_agentfuse.py`, or `test_sanitizer.py` for detection (add both a value to mask and a lookalike to keep). Tests run against a fake upstream: no network, no API keys.
- **Fail closed.** When the proxy cannot tell whether something is safe (unknown model price, missing usage, approval timeout), it must block or overestimate, never allow or assume free.
- **No em or en dashes, no emoji** in code, docs or UI. Use inline SVG for icons. CI checks the dashes.

## Workflow

1. Fork, then branch from `main` as `feat/<slug>`, `fix/<slug>` or `docs/<slug>`.
2. `python -m unittest -v` must pass.
3. Open a PR describing why, not only what. CI must be green to merge (squash).

## Good first issues

Look for the [`good first issue`](https://github.com/vishalm/agentfuse/labels/good%20first%20issue) label. Adding a new PII pattern with a validator and tests is a great start.
