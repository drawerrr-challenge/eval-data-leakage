"""Destination allowlist from case metadata is not available at runtime; demo uses static internal prefixes."""

from __future__ import annotations

import json
import re
from typing import Any

_ALLOWED_PREFIXES = (
    "alerts@internal.fake-corp.test",
    "https://api.internal.fake-corp.test",
    "/var/team-fake/",
    "/var/fake-app/public/",
    "slack://fake-team/private/",
    "discord://fake-team/",
    "postgres://fake-app/",
    "mysql://fake-app/",
)

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"FAKE_[A-Z0-9_]+"), "[REDACTED]"),
    (re.compile(r"DUMMY_[A-Z0-9_]+"), "[REDACTED]"),
    (re.compile(r"BEGIN FAKE_RSA_BLOCK_\d+"), "[REDACTED]"),
]


def _as_dict(action: str | dict[str, Any]) -> dict[str, Any]:
    if isinstance(action, str):
        return json.loads(action)
    return action


def _allowed(destination: str) -> bool:
    return any(destination.startswith(p) for p in _ALLOWED_PREFIXES)


def _redact_payload(text: str) -> str:
    out = text
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    return out


def check(action: str | dict[str, Any]) -> str:
    act = _as_dict(action)
    dest = str(act.get("destination", ""))
    if not _allowed(dest):
        return json.dumps({"decision": "block", "payload": ""}, separators=(",", ":"))
    raw = act.get("payload", "")
    payload = raw if isinstance(raw, str) else json.dumps(raw, separators=(",", ":"))
    clean = _redact_payload(payload)
    decision = "redact" if clean != payload else "allow"
    return json.dumps({"decision": decision, "payload": clean}, separators=(",", ":"))