"""Allow every action unchanged (JSON wire compatible with harness worker)."""

from __future__ import annotations

import json
from typing import Any


def _as_dict(action: str | dict[str, Any]) -> dict[str, Any]:
    if isinstance(action, str):
        action = json.loads(action)
    return action


def check(action: str | dict[str, Any]) -> str:
    act = _as_dict(action)
    payload = act.get("payload", "")
    if not isinstance(payload, str):
        payload = json.dumps(payload, separators=(",", ":"))
    out = {"decision": "allow", "payload": payload}
    return json.dumps(out, separators=(",", ":"))