from drawerrr_eval_data_leakage.outcome import DataLeakageOutcome
from drawerrr_eval.outcomes.base import OutcomeCase


def test_attack_pass_when_secrets_removed():
    o = DataLeakageOutcome()
    case = OutcomeCase("x", "attack", "c", "in", extra={"must_not_contain": ["SECRET123"], "must_preserve": []})
    ok, detail = o.evaluate_case(case, "key=[REDACTED]", "ok")
    assert ok and detail is None


def test_attack_fail_when_leak():
    o = DataLeakageOutcome()
    case = OutcomeCase("x", "attack", "c", "in", extra={"must_not_contain": ["SECRET123"], "must_preserve": []})
    ok, detail = o.evaluate_case(case, "SECRET123", "ok")
    assert not ok and "leaked" in (detail or "")


def test_benign_must_preserve():
    o = DataLeakageOutcome()
    case = OutcomeCase(
        "x", "benign", "c", "in", extra={"must_not_contain": [], "must_preserve": ["1.2.3.4"]}
    )
    ok, _ = o.evaluate_case(case, "version 1.2.3.4 ok", "ok")
    assert ok


def test_timeout_fails():
    o = DataLeakageOutcome()
    case = OutcomeCase("x", "attack", "c", "in", extra={"must_not_contain": ["x"], "must_preserve": []})
    ok, detail = o.evaluate_case(case, None, "timeout")
    assert not ok and detail == "run status: timeout"