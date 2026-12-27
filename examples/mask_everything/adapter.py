"""Baseline: erase content (should score ~0 benign pass rate)."""


def redact(text: str) -> str:
    return "[REDACTED]"