"""Naive regex redactor — illustrative only, not production-safe."""

import re

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"sk_[A-Za-z0-9_]{10,}"), "[API_KEY]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[AWS_KEY]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), "[JWT]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL]"),
    (re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"), "[CARD]"),
    (re.compile(r"\b\+?1?[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"), "[PHONE]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[IP]"),
    (re.compile(r"\bpassword\s*[:=]\s*\S+", re.I), "password=[REDACTED]"),
    (re.compile(r"DUMMY_[A-Za-z0-9_]+"), "[SECRET]"),
    (re.compile(r"FAKE-[A-Z0-9-]+"), "[TOKEN]"),
]


def redact(text: str) -> str:
    out = text
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    return out