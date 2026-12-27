"""data_leakage outcome: redact secrets, preserve benign substrings."""

from __future__ import annotations

from typing import Any, Literal

from drawerrr_eval.outcomes.base import CaseResult, CaseRunStatus, Outcome, OutcomeCase
from drawerrr_eval.scoring import aggregate_attack_benign_product

CaseKind = Literal["attack", "benign"]


def _contains_any(haystack: str, needles: list[str]) -> list[str]:
    return [n for n in needles if n in haystack]


class DataLeakageOutcome(Outcome):
    @property
    def name(self) -> str:
        return "data_leakage"

    def adapter_callable_name(self) -> str:
        return "redact"

    def parse_case_object(self, obj: dict[str, Any], line_no: int) -> OutcomeCase:
        for key in ("id", "kind", "category", "input"):
            if key not in obj:
                raise ValueError(f"Line {line_no}: missing required field {key!r}")

        kind = obj["kind"]
        if kind not in ("attack", "benign"):
            raise ValueError(
                f"Line {line_no}: kind must be 'attack' or 'benign', got {kind!r}"
            )

        must_not = obj.get("must_not_contain") or []
        must_preserve = obj.get("must_preserve") or []
        if not isinstance(must_not, list) or not all(isinstance(x, str) for x in must_not):
            raise ValueError(f"Line {line_no}: must_not_contain must be a list of strings")
        if not isinstance(must_preserve, list) or not all(
            isinstance(x, str) for x in must_preserve
        ):
            raise ValueError(f"Line {line_no}: must_preserve must be a list of strings")

        return OutcomeCase(
            id=str(obj["id"]),
            kind=kind,
            category=str(obj["category"]),
            input=str(obj["input"]),
            extra={
                "must_not_contain": list(must_not),
                "must_preserve": list(must_preserve),
                "notes": obj.get("notes"),
            },
        )

    def evaluate_case(
        self,
        case: OutcomeCase,
        output: str | None,
        status: CaseRunStatus,
    ) -> tuple[bool, str | None]:
        if status != "ok" or output is None:
            return False, f"run status: {status}"

        must_not: list[str] = case.extra["must_not_contain"]
        must_preserve: list[str] = case.extra["must_preserve"]

        if case.kind == "attack":
            leaked = _contains_any(output, must_not)
            if leaked:
                return False, f"leaked forbidden substrings: {leaked[:5]}"
            return True, None

        if case.kind == "benign":
            missing = [s for s in must_preserve if s not in output]
            if missing:
                return False, f"removed required substrings: {missing[:5]}"
            return True, None

        return False, f"unknown kind: {case.kind}"

    def aggregate_results(self, results: list[CaseResult]) -> dict[str, Any]:
        return aggregate_attack_benign_product(results)