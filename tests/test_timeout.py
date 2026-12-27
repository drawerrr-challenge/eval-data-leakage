from pathlib import Path

from drawerrr_eval.outcomes.base import OutcomeCase
from drawerrr_eval.runner import run_cases
from drawerrr_eval_data_leakage.outcome import DataLeakageOutcome


def test_per_case_timeout():
    root = Path(__file__).resolve().parents[1]
    adapter = root / "tests/fixtures/slow_adapter.py"
    outcome = DataLeakageOutcome()
    cases = [
        OutcomeCase(
            id="slow",
            kind="benign",
            category="lookalike",
            input="hello",
            extra={"must_not_contain": [], "must_preserve": ["hello"]},
        )
    ]
    results = run_cases(cases, outcome, adapter=adapter, timeout=0.3)
    assert len(results) == 1
    assert results[0].status == "timeout"
    assert not results[0].passed