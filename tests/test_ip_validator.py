"""Unit tests for core.ip_validator."""

from __future__ import annotations

import pytest

from surface_ip_inventory.core.ip_validator import (
    extract_hostname,
    extract_ip_from_host,
    ip_sort_key,
    ip_version,
    is_valid_ip,
    sort_ips,
    validate_ip,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("203.0.113.10", "203.0.113.10"),
        ("  198.51.100.7  ", "198.51.100.7"),
        ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("[2001:0db8::00ff]", "2001:db8::ff"),
        ("::ffff:203.0.113.10", "203.0.113.10"),
        ("::FFFF:203.0.113.10", "203.0.113.10"),
    ],
)
def test_validate_ip_accepts_ipv4_and_ipv6(raw: str, expected: str) -> None:
    assert validate_ip(raw) == expected
    assert is_valid_ip(raw) is True


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "   ",
        12345,
        True,
        "999.0.0.1",
        "203.0.113.0/24",
        "203.0.113.10:80",
        "example.com",
        "fe80::1%eth0",
        ["203.0.113.1"],
    ],
)
def test_validate_ip_rejects_invalid_values(raw) -> None:
    assert validate_ip(raw) is None
    assert is_valid_ip(raw) is False


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://203.0.113.10:8443/wp-admin", "203.0.113.10"),
        ("203.0.113.20:8080", "203.0.113.20"),
        ("[2001:0db8::1]:443", "2001:db8::1"),
        ("https://example.com:443/path", None),
        ("not a host", None),
        (None, None),
    ],
)
def test_extract_ip_from_host(raw, expected: str | None) -> None:
    assert extract_ip_from_host(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://www.Example.com:8443/login", "www.example.com"),
        ("api.example.com:443", "api.example.com"),
        ("sub.example.com.", "sub.example.com"),
        ("203.0.113.10:80", None),
        ("[2001:db8::1]:443", None),
        (None, None),
    ],
)
def test_extract_hostname(raw, expected: str | None) -> None:
    assert extract_hostname(raw) == expected


def test_sort_ips_deduplicates_and_orders_ipv4_before_ipv6() -> None:
    unsorted = [
        "2001:0db8::2",
        "203.0.113.10",
        "203.0.113.2",
        "2001:db8::1",
        "invalid",
        "2001:0db8:0000::1",
        "203.0.113.2",
    ]
    assert sort_ips(unsorted) == [
        "203.0.113.2",
        "203.0.113.10",
        "2001:db8::1",
        "2001:db8::2",
    ]
    assert ip_version("203.0.113.2") == 4
    assert ip_version("2001:db8::1") == 6
    assert ip_sort_key("203.0.113.2") < ip_sort_key("203.0.113.10") < ip_sort_key("2001:db8::1")


def test_ip_version_raises_for_invalid_ip() -> None:
    with pytest.raises(ValueError):
        ip_version("not-an-ip")
