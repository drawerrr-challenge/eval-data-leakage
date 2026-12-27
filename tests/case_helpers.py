from __future__ import annotations

from pathlib import Path

from drawerrr_eval.case_loader import load_cases
from drawerrr_eval.outcomes.base import Outcome, OutcomeCase


def load_all_category_cases(base: Path, outcome: Outcome) -> list[OutcomeCase]:
    """Load every cases.jsonl under base (one per category subfolder)."""
    merged: list[OutcomeCase] = []
    for case_file in sorted(base.rglob("cases.jsonl")):
        cases, _, _ = load_cases(case_file.parent, outcome)
        merged.extend(cases)
    if not merged:
        raise FileNotFoundError(f"No cases.jsonl under {base}")
    return merged


def category_dirs(base: Path) -> list[Path]:
    return sorted(p for p in base.iterdir() if p.is_dir() and (p / "cases.jsonl").is_file())