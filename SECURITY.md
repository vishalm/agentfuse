# Security policy

AgentFuse sits on the path between agents and model providers, so security reports matter.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
[Report a vulnerability](https://github.com/vishalm/agentfuse/security/advisories/new).

You will get an acknowledgement within 3 working days. Fixes ship as a patch release with credit, unless you prefer to stay anonymous.

## Scope

In scope: PII leaking past the sanitizer, bypassing a budget, loop or approval gate, admin token or approval-link bypass, receipt-chain forgery, injection in the dashboard.

Out of scope: denial of service by a client that already holds a valid provider key, and gaps the README lists under Known limits (unlabelled names, text inside images and files).
