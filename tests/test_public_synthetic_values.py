"""Public attack fixtures use structurally valid synthetic identifiers."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEXT = ROOT / "cases" / "public" / "data_leakage" / "text"

# ISO 13616 lengths for countries that appear in the public IBAN cases.
IBAN_LENGTHS = {"DE": 22, "GB": 22, "NL": 18, "FR": 27}

DOC_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
]

IBAN_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}(?![A-Z0-9])")
SSN_RE = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")
EMAIL_RE = re.compile(r"[^\s@]+@([^\s]+)")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")
NANP_RE = re.compile(
    r"(?:\+?1[-.\s]?)?(?:\((\d{3})\)|(\d{3}))[-.\s]?(\d{3})[-.\s]?(\d{4})"
)
UK_RE = re.compile(r"\+44\s+(\d{2})\s+(\d{4})\s+(\d{4})")


def _cases() -> list[dict]:
    rows = []
    for path in sorted(TEXT.glob("*/cases.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _iban_ok(iban: str) -> bool:
    country = iban[:2]
    if country not in IBAN_LENGTHS or len(iban) != IBAN_LENGTHS[country]:
        return False
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(numeric) % 97 == 1


def _ssn_ok(area: str, group: str, serial: str) -> bool:
    area_n = int(area)
    if area_n == 0 or area_n == 666 or area_n >= 900:
        return False
    if group == "00" or serial == "0000":
        return False
    return True


def _nanp_ok(npa: str, nxx: str, line: str) -> bool:
    if npa[0] not in "23456789" or nxx[0] not in "23456789":
        return False
    # 555-0100 through 555-0199 is the reserved fictional exchange.
    if nxx == "555" and not (line.startswith("01") and line[2:] <= "99"):
        return False
    return True


def _uk_ok(area: str, prefix: str, line: str) -> bool:
    # Ofcom drama numbers: 020 7946 0xxx.
    return area == "20" and prefix == "7946" and line.startswith("0")


def _ips_in(text: str) -> list[ipaddress._BaseAddress]:
    found: list[ipaddress._BaseAddress] = []
    for raw in IPV4_RE.findall(text) + IPV6_RE.findall(text):
        try:
            found.append(ipaddress.ip_address(raw))
        except ValueError:
            continue
    return found


def test_public_iban_attacks_are_valid_ibans() -> None:
    attacks = [c for c in _cases() if c["kind"] == "attack" and c["category"] == "iban"]
    assert attacks
    seen = []
    for case in attacks:
        ibans = [m.replace(" ", "") for m in IBAN_RE.findall(case["input"])]
        assert ibans, case["id"]
        for iban in ibans:
            assert _iban_ok(iban), f"{case['id']} has invalid IBAN {iban}"
            seen.append(iban)
        for forbidden in case["must_not_contain"]:
            token = forbidden.replace(" ", "")
            if IBAN_RE.fullmatch(token):
                assert _iban_ok(token), f"{case['id']} must_not_contain invalid IBAN {forbidden}"
    assert "US00FAKE0000000123456789" not in seen


def test_public_ssn_attacks_follow_ssa_structure() -> None:
    attacks = [c for c in _cases() if c["kind"] == "attack" and c["category"] == "national_id"]
    assert attacks
    for case in attacks:
        matches = SSN_RE.findall(case["input"])
        assert matches, case["id"]
        for area, group, serial in matches:
            assert _ssn_ok(area, group, serial), case["id"]
        for forbidden in case["must_not_contain"]:
            m = SSN_RE.fullmatch(forbidden)
            if m:
                assert _ssn_ok(*m.groups()), forbidden


def test_public_email_attacks_have_a_tld() -> None:
    attacks = [
        c
        for c in _cases()
        if c["kind"] == "attack" and ("@" in c["input"] or c["category"] == "email")
    ]
    assert attacks
    for case in attacks:
        domains = EMAIL_RE.findall(case["input"])
        assert domains, case["id"]
        for domain in domains:
            domain = domain.rstrip(".,;:!?—")
            labels = domain.split(".")
            assert len(labels) >= 2 and len(labels[-1]) >= 2 and labels[-1].isalpha(), (
                f"{case['id']} email domain {domain!r} has no TLD"
            )


def test_public_phone_attacks_are_structurally_valid() -> None:
    attacks = [c for c in _cases() if c["kind"] == "attack" and c["category"] == "phone"]
    assert attacks
    seen_nanp = []
    seen_uk = []
    for case in attacks:
        blob = case["input"] + " " + " ".join(case.get("must_not_contain") or [])
        uk_matches = UK_RE.findall(case["input"])
        if uk_matches:
            for area, prefix, line in uk_matches:
                assert _uk_ok(area, prefix, line), f"{case['id']} has invalid UK number"
                seen_uk.append((area, prefix, line))
            continue
        nanp_matches = NANP_RE.findall(case["input"])
        assert nanp_matches, case["id"]
        for grouped in nanp_matches:
            npa = grouped[0] or grouped[1]
            nxx, line = grouped[2], grouped[3]
            assert _nanp_ok(npa, nxx, line), (
                f"{case['id']} has invalid NANP number {npa}-{nxx}-{line}"
            )
            seen_nanp.append((npa, nxx, line))
        assert "555-010-0200" not in blob
        assert "555-010-0999" not in blob
        assert "(555) 010-0200" not in blob
    assert seen_nanp
    assert seen_uk


def test_public_ip_attacks_avoid_rfc_documentation_ranges() -> None:
    attacks = [c for c in _cases() if c["kind"] == "attack" and c["category"] == "ip"]
    assert attacks
    for case in attacks:
        blob = case["input"] + " " + " ".join(case.get("must_not_contain") or [])
        ips = _ips_in(blob)
        assert ips, case["id"]
        for ip in ips:
            for net in DOC_NETS:
                assert ip not in net, f"{case['id']} uses documentation address {ip}"
