"""Unit tests for core.scope_filter."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from surface_ip_inventory.core.models import AssetRecord
from surface_ip_inventory.core.scope_filter import ScopeError, ScopeFilter, normalize_asn, normalize_domain


def test_normalize_asn() -> None:
    assert normalize_asn("AS64500") == "AS64500"
    assert normalize_asn("as64500") == "AS64500"
    assert normalize_asn("64500") == "AS64500"
    assert normalize_asn(64500) == "AS64500"
    assert normalize_asn(0) is None
    assert normalize_asn(-1) is None
    assert normalize_asn(True) is None
    assert normalize_asn("ASinvalid") is None


def test_normalize_domain() -> None:
    assert normalize_domain("Example.COM.") == "example.com"
    assert normalize_domain("*.sub.example.com") == "sub.example.com"
    assert normalize_domain("*") is None
    assert normalize_domain("com") is None
    assert normalize_domain("203.0.113.1") is None
    assert normalize_domain("bad domain.com") is None
    assert normalize_domain(None) is None


def test_scope_from_file_and_matching(tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(
        json.dumps(
            {
                "cidrs": ["203.0.113.0/24", "2001:db8::/32"],
                "asns": ["as64500"],
                "domains": ["Example.com"],
            }
        ),
        encoding="utf-8",
    )

    scope = ScopeFilter.from_file(scope_file)

    in_cidr_v4 = AssetRecord(ip="203.0.113.42", provider="shodan")
    in_cidr_v6 = AssetRecord(ip="2001:db8::55", provider="shodan")
    in_asn = AssetRecord(ip="198.51.100.10", provider="fofa", asns=("64500",))
    in_domain = AssetRecord(ip="198.51.100.20", provider="censys", domains=("blog.example.com",))
    not_domain_suffix = AssetRecord(ip="198.51.100.30", provider="censys", domains=("notexample.com",))
    out_of_scope = AssetRecord(ip="192.0.2.99", provider="zoomeye", asns=("AS64599",), domains=("other.org",))

    assert scope.check_record(in_cidr_v4) == ["cidr:203.0.113.0/24"]
    assert scope.check_record(in_cidr_v6) == ["cidr:2001:db8::/32"]
    assert scope.check_record(in_asn) == ["asn:AS64500"]
    assert scope.check_record(in_domain) == ["domain:example.com"]
    assert scope.is_in_scope(not_domain_suffix) is False
    assert scope.is_in_scope(out_of_scope) is False


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"cidrs": [], "asns": [], "domains": []},
        {"cidrs": ["0.0.0.0/0"]},
        {"cidrs": ["0.0.0.0/1"]},
        {"cidrs": ["::/0"]},
        {"cidrs": ["2000::/4"]},
        {"cidrs": ["not-a-cidr"]},
        {"asns": ["AS0"]},
        {"domains": ["*"]},
        {"domains": ["com"]},
        "not-a-dict",
    ],
)
def test_scope_rejects_unrestricted_or_invalid_definitions(payload) -> None:
    with pytest.raises(ScopeError):
        ScopeFilter.from_dict(payload)


def test_scope_missing_or_corrupt_file(tmp_path: Path) -> None:
    with pytest.raises(ScopeError):
        ScopeFilter.from_file(tmp_path / "missing.json")

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{broken json", encoding="utf-8")
    with pytest.raises(ScopeError):
        ScopeFilter.from_file(bad_file)
