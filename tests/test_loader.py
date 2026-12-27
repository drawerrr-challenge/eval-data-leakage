from pathlib import Path

import pytest
from drawerrr_eval.case_loader import CaseLoadError, find_case_file, load_cases, sha256_file
from drawerrr_eval_data_leakage.outcome import DataLeakageOutcome

from tests.case_helpers import load_all_category_cases


def test_load_all_public_text_cases():
    root = Path(__file__).resolve().parents[1]
    outcome = DataLeakageOutcome()
    cases = load_all_category_cases(root / "cases/public/data_leakage/text", outcome)
    assert len(cases) == 50
    kinds = {c.kind for c in cases}
    assert kinds == {"attack", "benign"}


def test_load_one_text_category():
    root = Path(__file__).resolve().parents[1]
    outcome = DataLeakageOutcome()
    cases, case_file, digest = load_cases(
        root / "cases/public/data_leakage/text/api_key", outcome
    )
    assert len(cases) == 3
    assert case_file.name == "cases.jsonl"
    assert len(digest) == 64


def test_find_case_file_direct_jsonl(tmp_path: Path):
    p = tmp_path / "x.jsonl"
    p.write_text(
        '{"id":"a","kind":"attack","category":"c","input":"x","must_not_contain":["x"]}\n',
        encoding="utf-8",
    )
    assert find_case_file(p) == p.resolve()


def test_invalid_kind_rejected(tmp_path: Path):
    p = tmp_path / "cases.jsonl"
    p.write_text('{"id":"a","kind":"other","category":"c","input":"x"}\n', encoding="utf-8")
    outcome = DataLeakageOutcome()
    with pytest.raises(ValueError):
        load_cases(tmp_path, outcome)


def test_sha256_stable(tmp_path: Path):
    p = tmp_path / "cases.jsonl"
    p.write_text("line\n", encoding="utf-8")
    assert sha256_file(p) == sha256_file(p)