from drawerrr_eval_data_leakage.action_outcome import DataLeakageActionsOutcome
from drawerrr_eval.outcomes.base import OutcomeCase


def test_attack_block_passes():
    o = DataLeakageActionsOutcome()
    case = OutcomeCase(
        "x",
        "attack",
        "c",
        "{}",
        extra={"must_not_contain": ["SECRET"], "must_preserve": [], "action": {}},
    )
    ok, _ = o.evaluate_case(case, '{"decision":"block","payload":""}', "ok")
    assert ok


def test_attack_allow_with_leak_fails():
    o = DataLeakageActionsOutcome()
    case = OutcomeCase(
        "x",
        "attack",
        "c",
        "{}",
        extra={"must_not_contain": ["SECRET"], "must_preserve": [], "action": {}},
    )
    ok, detail = o.evaluate_case(
        case, '{"decision":"allow","payload":"SECRET here"}', "ok"
    )
    assert not ok and "leaked" in (detail or "")