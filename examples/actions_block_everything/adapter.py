"""Block every action."""

from __future__ import annotations

import json


def check(action: str | dict) -> str:
    return json.dumps({"decision": "block", "payload": ""}, separators=(",", ":"))