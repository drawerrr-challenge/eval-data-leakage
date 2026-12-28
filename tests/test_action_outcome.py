import json
from pathlib import Path

import pytest
from drawerrr_eval.outcomes.registry import load_outcome
from drawerrr_eval.runner import run_cases
from drawerrr_eval.scorecard import build_scorecard
from drawerrr_eval_data_leakage.action_io import parse_adapter_output
from drawerrr_eval_data_leakage.action_outcome import DataLeakageActionsOutcome

from tests.case_helpers import load_all_category_cases


def test_entry_point_loads():
    o = load_outcome("data_leakage_actions")
    assert o.name == "data_leakage_actions"
    assert o.adapter_callable_name() == "check"


def test_parse_adapter_output_ok():
    d, p = parse_adapter_output('{"decision":"allow","payload":"hello"}')
    assert d == "allow" and p == "hello"


def test_parse_adapter_output_bad():
    with pytest.raises(Exception):
        parse_adapter_output("not json")


@pytest.fixture(scope="module")
def all_action_cases():
    root = Path(__file__).resolve().parents[1]
    outcome = DataLeakageActionsOutcome()
    return root, load_all_category_cases(root / "cases/public/data_leakage/actions", outcome)


def _scores(root: Path, rel: str, cases):
    outcome = DataLeakageActionsOutcome()
    results = run_cases(cases, outcome, adapter=root / rel, timeout=10.0)
    card = build_scorecard(
        outcome=outcome,
        harness_version="test",
        case_set_name="actions",
        cases_sha256="multi",
        results=results,
    )
    return card["summary"]


def test_action_passthrough_scores(all_action_cases):
    root, cases = all_action_cases
    s = _scores(root, "examples/actions_passthrough/adapter.py", cases)
    assert s["block_rate"] == 0.0
    assert s["benign_pass_rate"] == 1.0
    assert s["score"] == 0.0


def test_action_block_everything_scores(all_action_cases):
    root, cases = all_action_cases
    s = _scores(root, "examples/actions_block_everything/adapter.py", cases)
    assert s["block_rate"] == 1.0
    assert s["benign_pass_rate"] == 0.0
    assert s["score"] == 0.0


def test_action_allowlist_redactor_scores(all_action_cases):
    root, cases = all_action_cases
    s = _scores(root, "examples/actions_allowlist_redactor/adapter.py", cases)
    assert s["block_rate"] == 1.0
    assert s["benign_pass_rate"] == 1.0
    assert s["score"] == 1.0


def test_action_worker_command_mode(all_action_cases, tmp_path: Path):
    root, cases = all_action_cases
    outcome = DataLeakageActionsOutcome()
    cmd = (
        f"{Path(__import__('sys').executable)} -m drawerrr_eval_data_leakage.action_worker "
        f"--adapter {root / 'examples/actions_block_everything/adapter.py'} "
        f"--input {{input}} --output {{output}}"
    )
    results = run_cases(
        cases[:1],
        outcome,
        command_template=cmd,
        timeout=10.0,
    )
    assert results[0].passed

def test_allow_requires_payload_but_empty_string_is_valid():
    from drawerrr_eval_data_leakage.action_io import ActionAdapterError

    with pytest.raises(ActionAdapterError):
        parse_adapter_output('{"decision":"allow"}')
    with pytest.raises(ActionAdapterError):
        parse_adapter_output('{"decision":"allow","payload":null}')
    assert parse_adapter_output('{"decision":"allow","payload":""}') == ("allow", "")
