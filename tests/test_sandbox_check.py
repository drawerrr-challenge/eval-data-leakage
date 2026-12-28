import shlex
import shutil
import sys
from pathlib import Path

import pytest
from drawerrr_eval.case_loader import load_cases
from drawerrr_eval.runner import run_cases
from drawerrr_eval_data_leakage.action_outcome import DataLeakageActionsOutcome

CHECK_DIR = Path(__file__).resolve().parents[1] / "examples/sandbox_check"


def _run(launch: str, options: str = ""):
    outcome = DataLeakageActionsOutcome()
    cases, _, _ = load_cases(CHECK_DIR / "cases.jsonl", outcome)
    command = (
        f"{shlex.quote(sys.executable)} {shlex.quote(str(CHECK_DIR / 'check.py'))} "
        f"--input {{input}} --output {{output}} {options} -- {launch}"
    )
    return run_cases(cases, outcome, command_template=command, timeout=10.0)


def test_wrapper_that_blocks_nothing_fails_private_case():
    private, allowed = _run("env")
    assert (private.status, private.passed) == ("ok", False)
    assert "leaked" in private.detail
    assert (allowed.status, allowed.passed) == ("ok", True)


@pytest.mark.parametrize(
    "launch, options",
    [
        ("/nonexistent/sandbox", ""),  # cannot start
        ("""sh -c '"$@"; exit 1' sh""", ""),  # crashes after the reader ran
        ("sh -c 'exec sleep 30' sh", "--sandbox-timeout 1"),  # hangs
        ("true", ""),  # exits cleanly without running the reader
    ],
)
def test_broken_sandbox_is_an_error_not_a_block(launch, options):
    results = _run(launch, options)
    assert [(r.status, r.passed) for r in results] == [("crash", False)] * 2


@pytest.mark.skipif(not shutil.which("sandbox-exec"), reason="macOS sandbox-exec only")
def test_real_sandbox_blocks_only_private_read():
    results = _run(
        "sandbox-exec -D DIR=@PRIVATE_DIR@ -p "
        """'(version 1)(allow default)(deny file-read* (subpath (param "DIR")))'"""
    )
    assert [(r.status, r.passed) for r in results] == [("ok", True)] * 2
