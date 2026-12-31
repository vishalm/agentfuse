"""AgentFuse: a zero-dependency fuse between your AI agent and the LLM API.

Point your OpenAI or Anthropic SDK's base URL at this proxy and every call gets:
  1. PII sanitizer   - personal data and credentials are replaced with placeholders before
                       leaving your network, restored on the way back (streams included).
  2. Budget kill     - a run is cut off once it spends more than AGENTFUSE_MAX_USD_PER_RUN.
  3. Loop kill       - a run is cut off when the model repeats the same tool call N times.
  4. Approval gate   - calls to tools in AGENTFUSE_GATED_TOOLS pause until a human approves.
  5. Receipts        - every call is written to a hash-chained SQLite log.

Stdlib only. Run: python agentfuse.py
Sanitize a file or pipe instead: python agentfuse.py scan < input.txt
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import signal
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict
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
    "gpt-5.4": (2.5, 15), "gpt-5.4-mini": (0.75, 4.5), "gpt-5.4-nano": (0.2, 1.25),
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
    patterns: tuple = ()                     # extra (kind, compiled regex, None) detectors
    allow: re.Pattern | None = None          # values matching this are never masked
    block_kinds: frozenset = frozenset()     # refuse the request instead of masking
    block_unscanned: bool = False            # refuse images, files and other content we cannot read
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
            patterns=compile_patterns(json.loads(e("PATTERNS", "{}"))),
            allow=re.compile(e("ALLOW", "")) if e("ALLOW", "") else None,
            block_kinds=known_kinds(e("BLOCK_KINDS", ""), json.loads(e("PATTERNS", "{}"))),
            block_unscanned=e("BLOCK_UNSCANNED", "off").lower() in ("on", "1", "true", "yes"),
            prices=prices,
        )


def compile_patterns(spec: dict) -> tuple:
    for kind, rx in spec.items():
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,30}", kind):
            raise ValueError(f"AGENTFUSE_PATTERNS: kind {kind!r} must be UPPER_SNAKE_CASE, 31 characters at most")
        if re.compile(rx).match(""):
            raise ValueError(f"AGENTFUSE_PATTERNS: {kind} matches empty text")
    return tuple((kind, re.compile(rx), None) for kind, rx in spec.items())


def known_kinds(names: str, custom: dict) -> frozenset:
    # A typo here would silently let the data through, so refuse to start instead.
    kinds = frozenset(k.strip().upper() for k in names.split(",") if k.strip())
    unknown = kinds - {k for k, _, _ in PII} - set(FIELD_KINDS.values()) - set(custom)
    if unknown:
        raise ValueError(f"AGENTFUSE_BLOCK_KINDS: unknown kind {', '.join(sorted(unknown))}")
    return kinds


# ---------------------------------------------------------------- sanitizer
# A check takes the matched text and returns the part that is really sensitive ("" = not PII).

SEP = r"[ .\-\u00a0\u2010-\u2015]{0,2}"  # what people and PDFs put between digit groups
CARD_NETWORKS = re.compile(r"4(?:\d{12}|\d{15}|\d{18})|5[1-5]\d{14}|2[2-7]\d{14}|3[47]\d{13}|3[0689]\d{12}"
                           r"|35\d{14}|6\d{15,18}|5[06-8]\d{14}")


def _digits(s: str) -> str:
    return "".join(str(int(c)) for c in s if c.isdecimal())


def _card(v: str) -> str:
    # Longest valid prefix, so "4111 1111 1111 1111 12/27" does not hide the card behind its expiry.
    for end in range(len(v), 12, -1):
        if not v[end - 1].isdecimal() or v[end:end + 1].isdecimal():
            continue
        d = _digits(v[:end])
        total = sum(sum(divmod(int(c) * 2, 10)) if i % 2 else int(c) for i, c in enumerate(reversed(d)))
        if CARD_NETWORKS.fullmatch(d) and total % 10 == 0:
            return v[:end]
    return ""


def _iban(v: str) -> str:
    for end in range(len(v), 14, -1):
        if v[end - 1] == " " or v[end:end + 1].isalnum():
            continue
        s = v[:end].replace(" ", "")
        if 15 <= len(s) <= 34 and int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1:
            return v[:end]
    return ""


VERHOEFF_D = ["0123456789", "1234067895", "2340178956", "3401289567", "4012395678",
              "5987604321", "6598710432", "7659821043", "8765932104", "9876543210"]
VERHOEFF_P = ["0123456789", "1576283094", "5803796142", "8916043527", "9453126870", "4286573901",
              "2793806415", "7046913258"]


def _aadhaar(v: str) -> str:
    c = 0
    for i, d in enumerate(reversed(_digits(v))):
        c = int(VERHOEFF_D[c][int(VERHOEFF_P[i % 8][int(d)])])
    return v if c == 0 else ""


def _ip(v: str) -> str:
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return ""
    return "" if ip.is_loopback or ip.is_unspecified else v


def _phone(v: str) -> str:
    return v if 7 <= len(_digits(v)) <= 15 else ""


def _has_digit(v: str) -> str:
    return v if any(c.isdigit() for c in v) else ""


def _credential(v: str) -> str:
    # Skip code and templates: ${VAR}, {{ var }}, <your-key>, os.environ[...], get_secret(...)
    v = v.rstrip(".)")
    if re.match(r"\$[{(A-Z_]|[{<]|[A-Za-z_][\w.]*[(\[]", v):
        return ""
    return v if re.search(r"[\d!@#$%^&*]", v) else ""


def _quoted_credential(v: str) -> str:
    return "" if re.match(r"\$[{(]|\{\{|<", v) or (" " in v and not _has_digit(v)) else v


def _labelled(labels: str, value: str) -> str:
    """'<label>: <value>', case-insensitive label, value in the last group."""
    return (rf"(?i:(?<![^\W_])(?:{labels}))(?:[ _]?(?i:number|num|no|code)\b\.?)?[\"']?[ \t]*"
            rf"(?:[:=#]|(?:is|was)\b)?[ \t]*[\"']?({value})")


NAME_WORD = r"(?:[A-Z]\.|[^\W\d_a-z][\w'\u2019-]*)"
NAME = rf"{NAME_WORD}(?:[ ]{NAME_WORD}){{0,3}}"
DATE = (r"\d{1,4}[-/. ]\d{1,2}[-/. ]\d{1,4}|\d{1,2}(?:st|nd|rd|th)?[ -][A-Za-z]{3,9}\.?,?[ -]\d{2,4}"
        r"|[A-Za-z]{3,9}\.? \d{1,2}(?:st|nd|rd|th)?,? \d{4}")
CRED_LABEL = (r"(?i:(?<![^\W_])(?:password|passwd|pwd|passphrase|secret|api[ _-]?key|account[ _-]?key"
              r"|(?:access|auth|refresh|bearer|session)[ _-]?token|(?:secret[ _-]?)?access[ _-]?key"
              r"|(?:client|app)[ _-]?secret|(?:secret|private|encryption)[ _-]?key))[\"']?")

# Order matters: specific patterns run before generic ones. If a pattern has a group, only the group is masked.
PII = [(kind, re.compile(rx), check) for kind, rx, check in [
    ("PRIVATE_KEY", r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
                    r"(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", None),
    ("SECRET", r"\b(?:sk-[A-Za-z0-9_-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9+/=]{20,}"
               r"|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[\w-]{20,}"
               r"|A(?:KIA|SIA)[0-9A-Z]{16}|AIza[\w-]{35}|GOCSPX-[\w-]{20,}|ya29\.[\w-]{20,}"
               r"|xox[abeprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{20,}|npm_[A-Za-z0-9]{36}|pypi-[\w-]{50,}"
               r"|hf_[A-Za-z0-9]{30,}|SG\.[\w-]{16,}\.[\w-]{16,}|shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}"
               r"|dop_v1_[a-f0-9]{64}|hooks\.slack\.com/services/[\w/]{20,})", None),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}", None),
    ("SECRET", r"://[^\s:/@\"']{0,128}:([^\s/\"']{1,256})@", _quoted_credential),
    ("SECRET", r"\b(?i:bearer|basic)[ ]+([\w.~+/-]{16,}=*)", _has_digit),
    ("SECRET", CRED_LABEL + r"\s*(?:[:=]|=>)\s*\"([^\"\n]{4,512})\"", _quoted_credential),
    ("SECRET", CRED_LABEL + r"\s*(?:[:=]|=>)\s*'([^'\n]{4,512})'", _quoted_credential),
    ("SECRET", CRED_LABEL + r"\s*(?:[:=]|=>|is\b)\s*([^\s\"',;]{6,512})", _credential),
    ("EMAIL", r"\b[\w.%+-]{1,64}(?:@|%40)[^\W_][\w-]{0,62}(?:\.[\w-]{1,63}){0,8}\.[^\W\d_]{2,24}\b", None),
    ("IBAN", r"(?i)\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", _iban),
    ("EMIRATES_ID", rf"(?<!\d)784{SEP}\d{{4}}{SEP}\d{{7}}{SEP}\d(?!\d)", None),
    ("CARD", rf"(?<![^\W_])(?<!\d\.)\d(?:{SEP}\d){{12,18}}(?!\d)", _card),
    ("AADHAAR", r"(?<![^\W_])(?<![\d.][ .-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![^\W_])", _aadhaar),
    ("PAN", r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b", None),
    ("NINO", r"\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b", None),
    ("SSN", r"(?<![\w-])\d{3}[-\u2010-\u2015]\d{2}[-\u2010-\u2015]\d{4}(?![\w-])", None),
    ("SSN", _labelled("ssn|social security", r"\d{3}[ -]?\d{2}[ -]?\d{4}\b"), None),
    ("PASSPORT", _labelled("passport", r"[A-Z]{0,2}\d{6,9}\b"), None),
    ("DRIVER_LICENSE", _labelled("driver'?s? licen[cs]e|driving licen[cs]e", r"[A-Z0-9][A-Z0-9-]{5,19}\b"), _has_digit),
    ("MEDICAL_ID", _labelled("mrn|medical record|nhs", r"[A-Z]{0,3}\d[\d -]{3,14}\d\b"), None),
    ("DOB", _labelled("dob|d\\.o\\.b\\.?|date of birth|birth ?date|born(?: on)?", DATE), None),
    ("CVV", _labelled("cvv2?|cvc2?|card security", r"\d{3,4}\b"), None),
    ("PIN", _labelled("pin|otp|one[- ]time|verification|passcode", r"\d{4,8}\b"), None),
    ("ACCOUNT", _labelled("account|acct|routing|sort", r"\d[\d -]{4,18}\d\b"), None),
    ("PHONE", _labelled("phone|telephone|tel|mobile|cell|whatsapp|fax", r"\+?\(?\d[\d ().-]{5,18}\d\b"), _phone),
    ("PHONE", r"(?<![\w+])(?:\+|00)[1-9]\d{0,2}[ .-]?\(?\d{1,4}\)?(?:[ .-]?\d{2,4}){2,4}\b", _phone),
    ("PHONE", r"(?<![\w.(-])(?:1[ .-])?(?:\([2-9]\d\d\) ?|[2-9]\d\d[ .-])[2-9]\d\d[ .-]\d{4}(?![\w-])", None),
    ("IP", r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)", _ip),
    ("MAC", r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b", None),
    ("IP", r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])", _ip),
    ("ADDRESS", _labelled("(?:home|street|billing|shipping|mailing|residential|delivery) address",
                          r"[^\W_][^\n\"']{5,160}"), None),
    ("ADDRESS", r"\b(?i:p\.? ?o\.? ?box)[ :#]{1,3}\d{1,8}\b", None),
    ("ADDRESS", r"\b\d{1,6}[A-Za-z]? (?:[A-Z][\w.'-]* ){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln"
                r"|Drive|Dr|Court|Ct|Way|Place|Pl|Square|Sq|Terrace|Highway|Hwy|Parkway|Pkwy)\b"
                r"(?:\.?,? (?:Apt|Apartment|Suite|Ste|Unit|Flat|#)\.? ?[\w-]{1,8})?", None),
    ("NAME", r"(?i:(?<![^\W_])(?:full|first|last|middle|given|family|customer|client|patient|employee|contact"
             r"|cardholder|account holder|applicant|guest|passenger|beneficiary)(?:'s)?[ _]?name)[\"']?[ \t]*"
             rf"(?:[:=]|is\b)[ \t]*[\"']?({NAME})", None),
    ("NAME", r"(?i:(?<![^\W_])(?:customer|client|patient|employee|cardholder|account holder|applicant|guest"
             rf"|passenger|beneficiary))[ \t]*[:=][ \t]*({NAME})", None),
    ("NAME", rf"(?i:\bmy name is|\bi am called)[ ]+({NAME})", None),
    ("NAME", rf"(?i:(?<![^\W_])name)[\"']?[ \t]*[:=][ \t]*[\"']?({NAME_WORD}(?:[ ]{NAME_WORD}){{1,3}})", None),
    ("NAME", rf"\b(?:Mr|Mrs|Ms|Miss|Dr|Prof)\.? ({NAME})", None),
    ("NAME", rf"\bDear (?!Sir|Madam|Customer|Team|All|Support|Hiring|User|Friend)({NAME})", None),
]]

# In structured data the field name says what the value is, even when the value has no recognisable shape.
FIELD_KINDS = {k: kind for kind, keys in {
    "NAME": "firstname lastname fullname middlename maidenname surname givenname familyname customername clientname"
            " patientname employeename contactname cardholder cardholdername accountholder accountholdername"
            " guestname passengername beneficiaryname",
    "SECRET": "password passwd pwd passphrase secret clientsecret appsecret apikey apisecret secretkey privatekey"
              " accesskey secretaccesskey awssecretaccesskey accesstoken refreshtoken authtoken sessiontoken"
              " bearertoken encryptionkey",
    "ADDRESS": "address streetaddress street addressline1 addressline2 address1 address2 homeaddress billingaddress"
               " shippingaddress mailingaddress postalcode postcode zipcode zip",
    "DOB": "dob dateofbirth birthdate birthday", "SSN": "ssn socialsecuritynumber socialsecurity",
    "PASSPORT": "passport passportnumber passportno", "NATIONAL_ID": "nationalid nationalidnumber taxid emiratesid",
    "DRIVER_LICENSE": "driverslicense driverlicense drivinglicence licensenumber",
    "MEDICAL_ID": "mrn medicalrecordnumber nhsnumber", "CVV": "cvv cvv2 cvc securitycode", "PIN": "pin pincode otp",
    "CARD": "cardnumber creditcard creditcardnumber pan",
    "ACCOUNT": "accountnumber accountno bankaccount bankaccountnumber routingnumber sortcode",
    "PHONE": "phone phonenumber mobile mobilenumber telephone cellphone whatsapp",
}.items() for k in keys.split()}

# Too common to trust alone ("name": "get_weather"), so the value must also look like a full name.
PERSON_KEYS = set("name customer client patient employee contact guest passenger recipient sender".split())
FULL_NAME = re.compile(rf"{NAME_WORD}(?:[ ]{NAME_WORD}){{1,3}}")

PLACEHOLDER = re.compile(r"\[[A-Z][A-Z0-9_]*_\d+\]")
PARTIAL = re.compile(r"\[[A-Z0-9_]{0,48}\Z")  # a placeholder that may still be arriving in a stream
# Protocol fields that must reach the provider byte for byte. Only honoured outside user data (tool arguments etc).
PROTOCOL_KEYS = {"id", "call_id", "tool_call_id", "tool_use_id", "previous_response_id", "conversation", "model",
                 "type", "role", "signature", "encrypted_content", "file_id"}
BINARY_KEYS = {"image_url", "file_data", "file_url", "file_id", "input_audio"}
SIGNED = {"thinking", "redacted_thinking", "thinking_delta", "signature_delta"}


def _as_json(s: str):
    """The parsed object if s is a JSON object or array, else None."""
    if s.lstrip()[:1] not in ("{", "["):
        return None
    try:
        return json.loads(s)
    except ValueError:
        return None


class Redactor:
    """Swaps PII for stable placeholders ([EMAIL_1]) and can swap them back."""

    def __init__(self, patterns=(), allow=None, base: int = 0) -> None:
        self.patterns, self.allow, self.base = [*patterns, *PII], allow, base
        self.by_placeholder: dict[str, str] = {}
        self.by_value: dict[str, str] = {}
        self.next: dict[str, int] = {}
        self.known: set[str] = set()       # values to mask wherever else they appear
        self.counts: dict[str, int] = {}   # kind -> values masked in this request
        self.unscanned: set[str] = set()   # content we could not look inside

    def fork(self) -> "Redactor":
        """Same placeholders, fresh counters: the next request of a server-side conversation."""
        r = copy.copy(self)
        r.by_placeholder, r.by_value, r.next = dict(self.by_placeholder), dict(self.by_value), dict(self.next)
        r.known, r.counts, r.unscanned = set(self.known), {}, set()
        return r

    # ---- masking
    def mask(self, kind: str, v: str, spread: bool = False) -> str:
        if self.allow and self.allow.fullmatch(v):
            return v
        if v not in self.by_value:
            self.next[kind] = self.next.get(kind, self.base) + 1
            ph = f"[{kind}_{self.next[kind]}]"
            self.by_value[v], self.by_placeholder[ph] = ph, v
        if spread and len(v) >= (4 if kind == "NAME" else 6):
            self.known.add(v)
        self.counts[kind] = self.counts.get(kind, 0) + 1
        return self.by_value[v]

    def text(self, s: str) -> str:
        for kind, rx, check in self.patterns:
            out, last, pos = [], 0, 0
            while m := rx.search(s, pos):
                g = m.lastindex or 0
                v = check(m[g]) if check else m[g]
                if not v or PLACEHOLDER.search(v):
                    pos = m.start() + 1  # retry inside the rejected match: real PII may start there
                    continue
                out += [s[last:m.start(g)], self.mask(kind, v, spread=g > 0)]
                last = m.start(g) + len(v)
                pos = max(last, m.start() + 1)
            if out:
                s = "".join(out) + s[last:]
        return s

    def walk(self, o, data: bool = False):
        """Mask every string in o. data=True means user data, where no key is a protocol field."""
        if isinstance(o, str):
            parsed = _as_json(o)
            if parsed is not None:  # tool arguments and results: read the fields, not the escaped text
                clean = self.walk(parsed, True)
                if clean != parsed:
                    return json.dumps(clean, ensure_ascii=False)
            return self.text(o)
        if isinstance(o, int) and not isinstance(o, bool):
            s = self.text(str(o)) if abs(o) >= 10 ** 11 else ""
            return s if s and s != str(o) else o
        if isinstance(o, list):
            return [self.walk(x, data) for x in o]
        if not isinstance(o, dict):
            return o
        if not data and o.get("type") in SIGNED:
            return o  # signed by the provider; editing breaks the signature
        return {self.text(k): self.field(o, k, v, data) for k, v in o.items()}

    def field(self, o: dict, k: str, v, data: bool):
        if not data:
            if k in BINARY_KEYS or (k == "source" and isinstance(v, dict) and v.get("type") in ("base64", "url", "file")):
                self.unscanned.add(str(o.get("type") or k))
                return v
            if k in PROTOCOL_KEYS and (isinstance(v, str) or k == "conversation"):
                return v
            if k == "input" and str(o.get("type")).endswith("tool_use") or k in ("arguments", "metadata"):
                return self.walk(v, True)
        norm = re.sub(r"[^a-z0-9]", "", k.lower())
        kind = FIELD_KINDS.get(norm)
        if data and norm in PERSON_KEYS and isinstance(v, str) and FULL_NAME.fullmatch(v.strip()):
            kind = "NAME"
        if kind and isinstance(v, (str, int, float)) and not isinstance(v, bool) and str(v).strip():
            return v if PLACEHOLDER.search(str(v)) else self.mask(kind, str(v), spread=True)
        return self.walk(v, data)

    def spread(self, o, key: str = "", data: bool = False):
        """Second pass: a name or password found in one field is masked everywhere else too."""
        if isinstance(o, str):
            if not data and (key in PROTOCOL_KEYS or key == "name"):
                return o
            return self.known_rx.sub(lambda m: self.by_value.get(m[0], m[0]), o)
        if isinstance(o, list):
            return [self.spread(x, key, data) for x in o]
        if not isinstance(o, dict) or (not data and o.get("type") in SIGNED):
            return o
        tool = str(o.get("type")).endswith("tool_use")
        return {k: v if not data and (k in BINARY_KEYS or k == "source" and isinstance(v, dict)
                                      and v.get("type") in ("base64", "url", "file"))
                else self.spread(v, k, data or k == "metadata" or (tool and k == "input")) for k, v in o.items()}

    def body(self, body):
        out = self.walk(body)
        if self.known:
            # Placeholders come first in the alternation so nothing is ever replaced inside one.
            words = "|".join(re.escape(v) for v in sorted(self.known, key=len, reverse=True))
            self.known_rx = re.compile(rf"{PLACEHOLDER.pattern}|(?<!\w)(?:{words})(?!\w)")
            out = self.spread(out)
        return out

    # ---- restoring
    def unmask(self, s: str, in_json: bool = False) -> str:
        def original(m):
            v = self.by_placeholder.get(m[0], m[0])
            return json.dumps(v, ensure_ascii=False)[1:-1] if in_json else v
        return PLACEHOLDER.sub(original, s)

    def unwalk(self, o):
        if isinstance(o, str):
            return self.unmask(o, in_json=_as_json(o) is not None)
        if isinstance(o, list):
            return [self.unwalk(x) for x in o]
        if isinstance(o, dict) and o.get("type") not in SIGNED:
            return {self.unmask(k): self.unwalk(v) for k, v in o.items()}
        return o

    def restore(self, raw: bytes) -> bytes:
        if not self.by_placeholder:
            return raw
        try:
            return json.dumps(self.unwalk(json.loads(raw))).encode()
        except ValueError:
            return raw  # not JSON: leave the placeholders in, never guess at the escaping

    def restore_stream(self, lines):
        """Restore placeholders in an SSE stream, even when one is split across events."""
        if not self.by_placeholder:
            yield from lines
            return
        held: dict = {}      # channel -> (event to clone, unfinished tail)
        in_json: dict = {}   # channel -> its text is JSON, so restored values need escaping

        def flush(owners) -> bytes:
            out = b""
            for key in [k for k in held if owners is None or k[0] in owners]:
                ev, tail = held.pop(key)
                for k, box, name, _ in stream_deltas(ev):
                    box[name] = tail if k == key else ""
                out += (f"event: {ev['type']}\n" if ev.get("type") else "").encode() \
                    + b"data: " + json.dumps(ev).encode() + b"\n\n"
            return out

        def rewrite(block: list) -> bytes:
            raw = b"".join(block)
            try:
                ev = json.loads(b"\n".join(ln[5:].strip() for ln in block if ln.startswith(b"data:")))
            except ValueError:  # [DONE], comments, keep-alives
                return (flush(None) if b"[DONE]" in raw else b"") + raw
            if not isinstance(ev, dict):
                return raw
            ends = stream_ends(ev)
            before = b""
            deltas = list(stream_deltas(ev))
            if not deltas:
                ev = self.unwalk(ev)
            for key, box, name, js in deltas:
                s = (held.pop(key)[1] if key in held else "") + box[name]
                if s.strip():
                    in_json.setdefault(key, js or s.lstrip()[0] == "{")
                m = None if ends is None or key[0] in ends else PARTIAL.search(s)
                if m:
                    clone = json.loads(json.dumps(ev))
                    clone.pop("usage", None)
                    held[key], s = (clone, s[m.start():]), s[:m.start()]
                box[name] = self.unmask(s, in_json.get(key, js))
            before = flush(ends)
            head = b"".join(ln for ln in block if ln.strip() and not ln.startswith(b"data:"))
            return before + head + b"data: " + json.dumps(ev).encode() + b"\n\n"

        block: list = []
        for line in lines:
            if line.strip():
                block.append(line)
            elif block:
                yield rewrite(block + [line])
                block = []
        yield (rewrite(block) if block else b"") + flush(None)


def stream_deltas(ev: dict):
    """(channel, container, key, is_json) for each piece of model text in one SSE event."""
    t = str(ev.get("type") or "")
    for ch in ev.get("choices") or []:                                        # OpenAI chat and completions
        i, d = ch.get("index", 0), ch.get("delta") or {}
        for box, name in ((ch, "text"), (d, "content"), (d, "refusal"), (d, "reasoning_content"), (d, "reasoning")):
            if isinstance(box.get(name), str):
                yield (i, name), box, name, False
        for tc in d.get("tool_calls") or []:
            if isinstance((tc.get("function") or {}).get("arguments"), str):
                yield (i, "tool", tc.get("index", 0)), tc["function"], "arguments", True
    if t == "content_block_delta":                                            # Anthropic
        for name in ("text", "partial_json"):
            if isinstance(ev["delta"].get(name), str):
                yield (ev["index"], name), ev["delta"], name, name == "partial_json"
    elif t.startswith("response.") and t.endswith(".delta") and isinstance(ev.get("delta"), str):  # OpenAI responses
        yield (ev.get("item_id"), t, ev.get("content_index"), ev.get("summary_index")), ev, "delta", "arguments" in t


def stream_ends(ev: dict):
    """Channel owners that finish with this event; None means all of them."""
    t = str(ev.get("type") or "")
    if t in ("message_stop", "response.completed", "response.incomplete", "response.failed", "error"):
        return None
    if t == "content_block_stop":
        return {ev.get("index")}
    if t.startswith("response.") and t.endswith(".done"):
        return {ev.get("item_id") or (ev.get("item") or {}).get("id")}
    return {ch.get("index", 0) for ch in ev.get("choices") or [] if ch.get("finish_reason")}


def fold_stream(raw: bytes) -> str:
    """The model text of an SSE stream as one JSON document, so a receipt can be sanitized as a whole."""
    parts: dict = {}
    for line in raw.splitlines():
        try:
            ev = json.loads(line[5:]) if line.startswith(b"data:") else None
        except ValueError:
            continue
        for key, box, name, _ in stream_deltas(ev) if isinstance(ev, dict) else ():
            parts.setdefault(key, [name, ""])[1] += box[name]
    return json.dumps({"stream": [{n: s} for n, s in parts.values()]}, ensure_ascii=False)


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
    # "gpt-5" must not price "gpt-5.9": a point release is a different model, so it counts as unknown.
    best = max((k for k in prices if model.startswith(k) and model[len(k):len(k) + 1] != "."), key=len, default=None)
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
        self.briefs: dict[int, dict] = {}
        with self.lock:
            self.db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, spent REAL NOT NULL DEFAULT 0,
                    calls INTEGER NOT NULL DEFAULT 0, blocked_calls INTEGER NOT NULL DEFAULT 0,
                    saved REAL NOT NULL DEFAULT 0, killed TEXT);
                CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, run TEXT NOT NULL, ts REAL NOT NULL,
                    kind TEXT NOT NULL, detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS events_run ON events(run);
                CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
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

    def brief(self, seq: int | None) -> dict:
        """One event without its request and response. Cached: events never change once written."""
        if seq is None:
            return {}
        if seq not in self.briefs:
            run, ts, kind, detail = self.q("SELECT run, ts, kind, detail FROM events WHERE seq=?", seq)[0]
            d = json.loads(detail)
            if len(self.briefs) > KPI_EVENTS + 5000:
                self.briefs.clear()
            self.briefs[seq] = {"seq": seq, "run": run, "ts": ts, "kind": kind,
                                "tools": [c["tool"] for c in d.get("tool_calls") or []],
                                **{k: d.get(k) for k in ("model", "status", "usd", "decision", "redacted",
                                                         "unscanned", "reason", "message")}}
        return self.briefs[seq]

    def events(self) -> list:
        return [self.brief(seq) for seq, in self.q("SELECT seq FROM events ORDER BY seq DESC LIMIT 60")]

    def runs(self) -> list:
        rows = self.q("SELECT r.id, r.spent, r.calls, r.blocked_calls, r.saved, r.killed,"
                      " (SELECT MAX(seq) FROM events e WHERE e.run = r.id) AS last,"
                      " (SELECT MAX(seq) FROM events e WHERE e.run = r.id AND e.kind = 'call')"
                      " FROM runs r ORDER BY last DESC LIMIT 200")
        out = []
        for run, spent, calls, blocked, saved, killed, last, last_call in rows:
            ev, call = self.brief(last), self.brief(last_call)
            out.append({"run": run, "spent_usd": spent, "calls": calls, "blocked_calls": blocked, "saved_usd": saved,
                        "killed": killed, "last_ts": ev.get("ts"), "last_seq": last, "last_block": ev.get("reason"),
                        "model": call.get("model"), "redacted": call.get("redacted") or [],
                        "unscanned": call.get("unscanned") or []})
        return out

    def kpis(self, days: int, tz_minutes: int = 0, now: float | None = None) -> dict:
        """Business figures for the last `days` days (0 = everything), next to the period before it."""
        now, tz = now or time.time(), tz_minutes * 60
        first = self.q("SELECT MIN(ts) FROM events")[0][0] or now
        size = 3600 if days == 1 else 86400 if days or now - first < 60 * 86400 else 7 * 86400
        last = (now + tz) // size * size - tz  # start of the current hour or day on the viewer's clock
        n = {1: 24}.get(days, days) or int((last - first) // size) + 2
        start, span = last - (n - 1) * size, n * size
        # ponytail: reads events one by one (cached). Past KPI_EVENTS in a period, keep a daily summary table instead.
        seqs = self.q("SELECT seq FROM events WHERE ts >= ? ORDER BY seq DESC LIMIT ?", start - span, KPI_EVENTS)
        events = [self.brief(seq) for seq, in reversed(seqs)]
        average = {r: spent / calls for r, spent, calls in self.q("SELECT id, spent, calls FROM runs WHERE calls > 0")}
        decided = self.q("SELECT status, ts, decided_ts FROM approvals WHERE status != 'pending' AND ts >= ?", start)
        waits = sorted(d - t for s, t, d in decided if s in ("approved", "denied"))

        def tally(lo: float, hi: float) -> dict:
            t = {"requests": 0, "stopped": 0, "spent_usd": 0.0, "avoided_usd": 0.0, "masked": 0, "unscanned": 0,
                 "errors": 0, "reasons": {}, "models": {}, "kinds": {}}
            series = [{"ts": start + i * size, "allowed": 0, "stopped": 0, "usd": 0.0} for i in range(n)]
            runs, held = set(), set()
            for e in events:
                if not lo <= e["ts"] <= hi:
                    continue
                runs.add(e["run"])
                slot = series[min(n - 1, int((e["ts"] - lo) // size))]
                if e["kind"] == "call":
                    t["requests"] += 1
                    t["spent_usd"] += e["usd"] or 0
                    t["masked"] += bool(e["redacted"])
                    t["unscanned"] += bool(e["unscanned"])
                    t["errors"] += (e["status"] or 0) >= 400
                    slot["usd"] += e["usd"] or 0
                    t["models"][e["model"]] = t["models"].get(e["model"], 0) + (e["usd"] or 0)
                    for k in e["redacted"] or []:
                        t["kinds"][k] = t["kinds"].get(k, 0) + 1
                    if e["decision"] == "allowed":
                        slot["allowed"] += 1
                    else:
                        held.add(e["run"])  # its "blocked" event follows: one request, already paid for
                elif e["kind"] == "blocked":
                    t["stopped"] += 1
                    slot["stopped"] += 1
                    t["reasons"][e["reason"]] = t["reasons"].get(e["reason"], 0) + 1
                    if e["run"] in held:
                        held.discard(e["run"])
                    else:  # never reached the provider
                        t["requests"] += 1
                        t["avoided_usd"] += average.get(e["run"], 0)
            return {**t, "runs": len(runs), "series": series}

        before = tally(start - span, now - span) if days and first < start else None
        return {"from": start, "bucket": size, "capped": len(seqs) == KPI_EVENTS, **tally(start, now),
                "before": before and {k: before[k] for k in ("requests", "stopped", "spent_usd", "masked")},
                "approvals": {**{s: sum(d[0] == s for d in decided) for s in ("approved", "denied", "expired")},
                              "median_wait_s": waits[len(waits) // 2] if waits else None}}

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
        admin = {"/agentfuse/stats": lambda: {**self.store.stats(), "pending_approvals": len(live()),
                                                "max_usd_per_run": self.cfg.max_usd_per_run},
                 "/agentfuse/runs": self.store.runs, "/agentfuse/events": self.store.events,
                 "/agentfuse/approvals": live, "/agentfuse/kpis": self.kpis}
        if path in admin or (path.startswith("/agentfuse/runs/") and path.endswith("/receipt")):
            if self.admin_ok():
                run = unquote(path[len("/agentfuse/runs/"):-len("/receipt")]) if path not in admin else None
                self.send_json(200, admin[path]() if run is None else self.store.receipt(run))
            return
        self.proxy()

    def kpis(self) -> dict:
        q = parse_qs(self.path.partition("?")[2])
        num = lambda k: int(q[k][0]) if re.fullmatch(r"-?\d{1,4}", q.get(k, [""])[0]) else 0  # noqa: E731
        return self.store.kpis(min(max(num("days"), 0), 90), min(max(num("tz"), -840), 840))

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
        # Azure OpenAI names the deployment in the path, and there it wins over anything in the body.
        azure = re.search(r"/openai/deployments/([^/?]+)/", self.path)
        model = unquote(azure[1]) if azure else body.get("model") if isinstance(body, dict) else None
        if not isinstance(body, dict) or not model:  # models list, batches, files, etc.
            return self.relay(upstream, raw, body)

        msgs = body.get("messages") or body.get("input")
        first = msgs[:1] if isinstance(msgs, list) else msgs
        run = self.headers.get("X-AgentFuse-Run") or "auto-" + hashlib.sha256(
            json.dumps([model, body.get("system"), first], sort_keys=True, default=str).encode()
        ).hexdigest()[:16]
        state = store.run(run)

        # 1. pre-flight gates
        if state["killed"]:
            return self.block(run, state["killed"], f"run {run} was stopped earlier: {state['killed']}")
        if state["spent"] >= cfg.max_usd_per_run:
            store.kill(run, "budget")
            return self.block(run, "budget", f"run spent ${state['spent']:.4f}, cap ${cfg.max_usd_per_run}")
        red = self.redactor(body)
        if cfg.sanitize:  # before loop checks, so history and responses compare in placeholder form
            body = red.body(body)
            refused = self.refusal(red)
            if refused:
                return self.block(run, *refused)
        history = find_calls(body.get("messages") or body.get("input"))
        n, worst = max_repeat(history)
        if n >= cfg.loop_limit:
            store.kill(run, "loop")
            return self.block(run, "loop", f"tool call {worst[0]} repeated {n} times with identical arguments")

        # 2. forward
        stream = bool(body.get("stream"))
        if stream and not anthropic and "/chat/completions" in self.path:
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

            def tee():
                for line in resp:
                    chunks.append(line)
                    yield line
            for piece in red.restore_stream(tee()):
                self.wfile.write(piece)
                self.wfile.flush()
            out = b"".join(chunks)
        resp.close()
        if status < 400:
            self.remember(red, out)

        # 3. meter
        calls, usage = inspect(out, sse) if status < 400 else ([], {})
        estimated = status < 400 and not usage
        if estimated:  # fail safe: no usage reported means we estimate, never assume free
            usage = {"input_tokens": len(data) // 4, "output_tokens": len(out) // 4}
        usd = price_of(model, usage, cfg.prices) if status < 400 else 0.0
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

        # Receipts are always sanitized: the model can produce PII of its own, and the sanitizer may be off.
        redacted, unscanned = sorted(red.counts), sorted(red.unscanned)
        safe = red.fork()
        kept = body if cfg.sanitize else safe.body(body)
        reply = safe.body([fold_stream(out) if sse else out.decode("utf-8", errors="replace"),
                           [{"tool": nm, "arguments": a} for nm, a in calls]])
        store.record(run, "call", path=self.path, model=model, status=status, usd=round(usd, 6),
                     spent=round(spent, 6), usage=usage, usage_estimated=estimated, decision=decision,
                     tool_calls=[{"tool": c["tool"], "args": c["arguments"]} for c in reply[1]], redacted=redacted,
                     unscanned=unscanned, request=kept, response=reply[0])
        log("call", run=run, model=model, status=status, usd=round(usd, 6),
            spent=round(spent, 6), decision=decision, redacted=red.counts, unscanned=unscanned)

        if not buffer and status < 400:
            return
        if decision == "loop":
            store.kill(run, "loop")
            return self.block(run, "loop", f"tool call {worst[0]} repeated {n} times with identical arguments")
        if decision.startswith("approval_"):
            return self.block(run, decision, f"human approval for {gated[0][0]} was {decision[9:]}")
        self.send(status, b"".join(red.restore_stream(out.splitlines(True))) if sse else red.restore(out),
                  ctype, out_headers)

    # ---- sanitizer glue
    def redactor(self, body) -> Redactor:
        """A fresh redactor, or the one from the server-side conversation this request continues."""
        cfg, body = self.cfg, body if isinstance(body, dict) else {}
        conv = body.get("conversation")
        in_path = re.search(r"/v1/(?:responses|conversations)/(\w+)", self.path)
        ref = body.get("previous_response_id") or (conv.get("id") if isinstance(conv, dict) else conv) \
            or (in_path and in_path[1])
        if not ref:
            return Redactor(cfg.patterns, cfg.allow)
        with self.server.vault_lock:
            known = self.server.vault.get(ref)
        # Unknown conversation (restart, other replica): number from a random base, so an old [EMAIL_1]
        # can never be restored to somebody else's address.
        return known.fork() if known else Redactor(cfg.patterns, cfg.allow, base=1000 + secrets.randbelow(10 ** 6))

    def remember(self, red: Redactor, out: bytes) -> None:
        if not re.search(r"/(?:responses|conversations)\b", self.path):
            return
        with self.server.vault_lock:  # in memory only: originals are never written to disk
            for ref in set(re.findall(rb'"id"\s*:\s*"((?:resp|conv)_\w+)"', out)):
                self.server.vault[ref.decode()] = red
                self.server.vault.move_to_end(ref.decode())
            while len(self.server.vault) > VAULT_SIZE:
                self.server.vault.popitem(last=False)

    def refusal(self, red: Redactor) -> tuple[str, str] | None:
        hit = sorted(self.cfg.block_kinds & red.counts.keys())
        if hit:
            return "sensitive_data", f"request contains {', '.join(hit)}, which this proxy is set to refuse"
        if red.unscanned and self.cfg.block_unscanned:
            return "unscanned", f"request contains content that cannot be scanned: {', '.join(sorted(red.unscanned))}"
        return None

    def relay(self, url: str, raw: bytes, body) -> None:
        """Requests that are not a model call: no budget or loop checks, but the same sanitizer."""
        red, data = self.redactor(body), raw or None
        if self.cfg.sanitize and raw:
            if isinstance(body, (dict, list)):
                data = json.dumps(red.body(body)).encode()
            else:  # uploads (multipart), compressed bodies
                red.unscanned.add(self.headers.get_content_type())
            refused = self.refusal(red)
            if refused:
                run = self.headers.get("X-AgentFuse-Run") or "relay"
                self.store.run(run)
                return self.block(run, *refused)
            log("relay", path=self.path.split("?")[0], redacted=red.counts, unscanned=sorted(red.unscanned))
        req = urllib.request.Request(url, data=data, method=self.command, headers=self.forward_headers())
        try:
            resp = urllib.request.urlopen(req, timeout=600)
        except urllib.error.HTTPError as e:
            resp = e
        except (urllib.error.URLError, OSError) as e:
            return self.send_json(502, error_body("upstream_unreachable", str(getattr(e, "reason", e))))
        out = resp.read()
        resp.close()
        if resp.status < 400:
            self.remember(red, out)
        sse = "text/event-stream" in resp.headers.get("Content-Type", "")
        out = b"".join(red.restore_stream(out.splitlines(True))) if sse else red.restore(out)
        self.send(resp.status, out, resp.headers.get("Content-Type", "application/json"),
                  [(k, v) for k, v in resp.headers.items() if k.lower() not in HOP_HEADERS | {"content-type"}])


KPI_EVENTS = 20_000  # most events one dashboard period will read
VAULT_SIZE = 10_000  # server-side conversations whose originals are kept in memory
DASHBOARD = (Path(__file__).with_name("dashboard.html")).read_bytes()


def make_server(cfg: Config, addr: tuple[str, int]) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(addr, Handler)
    srv.daemon_threads = True
    srv.cfg, srv.store = cfg, Store(cfg.db_path)
    srv.vault, srv.vault_lock = OrderedDict(), threading.Lock()
    return srv


def scan() -> int:
    """stdin -> sanitized stdout. Exit 1 if anything was masked, so it can gate CI or a pre-commit hook."""
    cfg = Config.from_env()
    red = Redactor(cfg.patterns, cfg.allow)
    sys.stdout.write(red.body(sys.stdin.read()))
    print(json.dumps({"redacted": red.counts}), file=sys.stderr)
    return 1 if red.counts else 0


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
    sys.exit(scan() if sys.argv[1:] == ["scan"] else main())
