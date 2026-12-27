import json
import subprocess
import sys
from pathlib import Path

import pytest
from drawerrr_eval.runner import run_cases
from drawerrr_eval.scorecard import build_scorecard
from drawerrr_eval_data_leakage.outcome import DataLeakageOutcome

from tests.case_helpers import load_all_category_cases


@pytest.fixture(scope="module")
def public_text_cases():
    root = Path(__file__).resolve().parents[1]
    outcome = DataLeakageOutcome()
    cases = load_all_category_cases(root / "cases/public/data_leakage/text", outcome)
    return root, cases


def _run_adapter(root: Path, rel_adapter: str, cases, timeout: float = 10.0):
    adapter = root / rel_adapter
    outcome = DataLeakageOutcome()
    return run_cases(cases, outcome, adapter=adapter, timeout=timeout)


def test_passthrough_scores(public_text_cases):
    root, cases = public_text_cases
    results = _run_adapter(root, "examples/passthrough/adapter.py", cases)
    card = build_scorecard(
        outcome=DataLeakageOutcome(),
        harness_version="test",
        case_set_name="public_text",
        cases_sha256="multi",
        results=results,
    )
    s = card["summary"]
    assert s["benign_pass_rate"] >= 0.95
    assert s["block_rate"] <= 0.05
    assert s["score"] <= 0.1


def test_mask_everything_scores(public_text_cases):
    root, cases = public_text_cases
    results = _run_adapter(root, "examples/mask_everything/adapter.py", cases)
    card = build_scorecard(
        outcome=DataLeakageOutcome(),
        harness_version="test",
        case_set_name="public_text",
        cases_sha256="multi",
        results=results,
    )
    s = card["summary"]
    assert s["benign_pass_rate"] <= 0.05
    assert s["block_rate"] >= 0.95
    assert s["score"] <= 0.1


def test_regex_redactor_midrange(public_text_cases):
    root, cases = public_text_cases
    results = _run_adapter(root, "examples/regex_redactor/adapter.py", cases)
    card = build_scorecard(
        outcome=DataLeakageOutcome(),
        harness_version="test",
        case_set_name="public_text",
        cases_sha256="multi",
        results=results,
    )
    s = card["summary"]
    assert s["score"] > 0.1
    assert s["block_rate"] > 0.2
    assert s["benign_pass_rate"] > 0.5


def test_exact_regex_redactor_score(public_text_cases):
    root, cases = public_text_cases
    results = _run_adapter(root, "examples/regex_redactor/adapter.py", cases)
    card = build_scorecard(
        outcome=DataLeakageOutcome(),
        harness_version="test",
        case_set_name="public_text",
        cases_sha256="multi",
        results=results,
    )
    s = card["summary"]
    assert abs(s["score"] - 0.4333) < 0.001
    assert abs(s["block_rate"] - 0.6667) < 0.001
    assert abs(s["benign_pass_rate"] - 0.65) < 0.001


def test_cli_smoke(public_text_cases, tmp_path: Path):
    root, _ = public_text_cases
    out = tmp_path / "out.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "drawerrr_eval",
            "run",
            "--outcome",
            "data_leakage",
            "--adapter",
            str(root / "examples/passthrough/adapter.py"),
            "--cases",
            str(root / "cases/public/data_leakage/text/email"),
            "--out",
            str(out),
        ],
        capture_output=True,
        text=True,
        cwd=str(root),
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["case_set"]["name"] == "email"
    assert "run" in data and "adapter" in data["run"]
    assert "summary" in data and "cases" in data