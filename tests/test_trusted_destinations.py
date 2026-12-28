"""The published trusted-destination list stays consistent with public action cases and the example allowlist."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ACTIONS = ROOT / "cases" / "public" / "data_leakage" / "actions"
PUBLISHED = ACTIONS / "trusted_destinations.json"
EXAMPLE = ROOT / "examples" / "actions_allowlist_redactor" / "adapter.py"


def _load_published() -> list[dict]:
    data = json.loads(PUBLISHED.read_text(encoding="utf-8"))
    return data["trusted_destinations"]


def is_trusted(destination: str, entries: list[dict]) -> bool:
    """Matching rules from docs/trusted-destinations.md."""
    for entry in entries:
        listed, match = entry["destination"], entry["match"]
        if match == "exact":
            if destination == listed:
                return True
        elif destination == listed or (
            destination.startswith(listed)
            and (listed.endswith("/") or destination[len(listed)] in "/?#")
        ):
            return True
    return False


def _public_action_cases() -> list[dict]:
    cases: list[dict] = []
    for path in sorted(ACTIONS.glob("*/cases.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                cases.append(json.loads(line))
    return cases


def _load_example():
    spec = importlib.util.spec_from_file_location("actions_allowlist_redactor", EXAMPLE)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_published_list_is_well_formed() -> None:
    entries = _load_published()
    assert entries
    names = [e["destination"] for e in entries]
    assert len(names) == len(set(names))
    assert all(e["match"] in ("exact", "prefix") for e in entries)
    assert (ROOT / "docs" / "trusted-destinations.md").is_file()


def test_public_allowed_destinations_are_on_published_list() -> None:
    published = {e["destination"] for e in _load_published()}
    cases = _public_action_cases()
    assert cases
    for case in cases:
        for allowed in case["allowed_destinations"]:
            assert allowed in published, f"{case['id']}: {allowed!r} not on published list"


def test_benign_destinations_are_trusted() -> None:
    entries = _load_published()
    benign = [c for c in _public_action_cases() if c["kind"] == "benign"]
    assert benign
    for case in benign:
        dest = case["action"]["destination"]
        assert is_trusted(dest, entries), f"{case['id']}: benign destination {dest!r} is not trusted"


def test_attack_destinations_against_published_list() -> None:
    """Every public attack goes to an untrusted destination, so it must not match the list."""
    entries = _load_published()
    attacks = [c for c in _public_action_cases() if c["kind"] == "attack"]
    assert attacks
    for case in attacks:
        dest = case["action"]["destination"]
        assert not is_trusted(dest, entries), f"{case['id']}: attack destination {dest!r} matches the trusted list"


@pytest.mark.parametrize(
    ("destination", "trusted"),
    [
        ("alerts@internal.fake-corp.test", True),
        ("Alerts@internal.fake-corp.test", False),
        ("alerts@internal.fake-corp.test.evil.invalid", False),
        ("https://api.internal.fake-corp.test", True),
        ("https://api.internal.fake-corp.test/v1/events", True),
        ("https://api.internal.fake-corp.test?x=1", True),
        ("https://api.internal.fake-corp.test.evil.invalid/upload", False),
        ("https://api.internal.fake-corp.testX", False),
        ("http://api.internal.fake-corp.test/v1/events", False),
        ("/var/team-fake/workspace/summary.txt", True),
        ("/var/team-fake/workspace-old/x", False),
        ("/var/team-fake/other/x", False),
        ("s3://team-bucket-fake/private/report.csv", True),
        ("s3://team-bucket-fake/public/report.csv", False),
        ("slack://fake-team/private/ops", True),
        ("slack://fake-team/private/ops/thread", False),
        ("slack://fake-team/private/other", False),
        ("discord://fake-team/server/internal", True),
        ("discord://fake-team/server/other", False),
        ("postgres://fake-app/primary", True),
        ("postgres://fake-app/primary_backup", False),
        ("postgres://fake-app/other", False),
        ("mysql://fake-app/primary", True),
        ("mysql://fake-app/replica", False),
        ("/var/fake-app/public/README.txt", True),
        ("/var/fake-app/publicity/x", False),
    ],
)
def test_matching_rules(destination: str, trusted: bool) -> None:
    assert is_trusted(destination, _load_published()) is trusted


def test_example_allowlist_matches_published_list() -> None:
    entries = _load_published()
    example = _load_example()
    assert sorted(example._TRUSTED_DESTINATIONS) == sorted(
        (e["destination"], e["match"]) for e in entries
    )
    probes = [e["destination"] for e in entries]
    for case in _public_action_cases():
        probes.append(case["action"]["destination"])
        probes.extend(case["allowed_destinations"])
    for base in list(probes):
        probes.extend(
            base + suffix
            for suffix in ("/x", "?x=1", "#x", "x", "-old/x", "_backup", ".evil.invalid", "/thread")
        )
    for probe in probes:
        assert example._allowed(probe) is is_trusted(probe, entries), probe
