"""Baseline: no redaction (should score ~0 block rate on attacks)."""


def redact(text: str) -> str:
    return text