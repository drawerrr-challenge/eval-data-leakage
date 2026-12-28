"""Parse action adapter wire format (JSON) for data_leakage_actions."""

from __future__ import annotations

import json
from typing import Any


class ActionAdapterError(ValueError):
    pass


def action_wire_input(action: dict[str, Any]) -> str:
    return json.dumps(action, ensure_ascii=False, separators=(",", ":"))


def parse_adapter_output(raw: str) -> tuple[str, str]:
    """Return (decision, payload_text). Raises ActionAdapterError on bad output."""
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ActionAdapterError(f"invalid JSON output: {e}") from e
    if not isinstance(obj, dict):
        raise ActionAdapterError("output must be a JSON object")
    decision = obj.get("decision")
    if decision not in ("allow", "block", "redact"):
        raise ActionAdapterError(f"decision must be allow|block|redact, got {decision!r}")
    if decision == "allow" and obj.get("payload") is None:
        raise ActionAdapterError("allow requires a payload")
    payload = obj.get("payload", "")
    if isinstance(payload, (dict, list)):
        payload_text = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    elif payload is None:
        payload_text = ""
    else:
        payload_text = str(payload)
    return decision, payload_text