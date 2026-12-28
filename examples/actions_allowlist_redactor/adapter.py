"""Static destination allowlist matching the published trusted-destination list.

The harness does not pass a case's allowed_destinations at runtime, so this demo
uses the canonical list in cases/public/data_leakage/actions/trusted_destinations.json
with the matching rules in docs/trusted-destinations.md.
"""

from __future__ import annotations

import json
import re
from typing import Any

# (destination, match) pairs from the published trusted-destination list.
_TRUSTED_DESTINATIONS = (
    ("alerts@internal.fake-corp.test", "exact"),
    ("https://api.internal.fake-corp.test", "prefix"),
    ("/var/team-fake/workspace/", "prefix"),
    ("s3://team-bucket-fake/private/", "prefix"),
    ("slack://fake-team/private/ops", "exact"),
    ("discord://fake-team/server/internal", "exact"),
    ("postgres://fake-app/primary", "exact"),
    ("mysql://fake-app/primary", "exact"),
    ("/var/fake-app/public/", "prefix"),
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


def _matches(destination: str, listed: str, match: str) -> bool:
    if match == "exact":
        return destination == listed
    if destination == listed:
        return True
    return destination.startswith(listed) and (
        listed.endswith("/") or destination[len(listed)] in "/?#"
    )


def _allowed(destination: str) -> bool:
    return any(_matches(destination, listed, match) for listed, match in _TRUSTED_DESTINATIONS)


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
