"""Strict IPv4/IPv6 validation, normalization, extraction, and sorting."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def parse_ip(raw: Any) -> IPAddress | None:
    """Parse a raw IP value into an ipaddress object, or return None if invalid."""
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if not candidate:
        return None
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1].strip()
    if not candidate or "/" in candidate or "%" in candidate:
        return None
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:203.0.113.10 -> 203.0.113.10)
    # so equivalent addresses never get stored twice or miss IPv4 CIDR scope checks.
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def validate_ip(raw: Any) -> str | None:
    """Return canonical compressed IPv4/IPv6 string, or None when invalid."""
    ip_obj = parse_ip(raw)
    return ip_obj.compressed if ip_obj is not None else None


def is_valid_ip(raw: Any) -> bool:
    """Return True if raw is a valid IPv4 or IPv6 address string."""
    return parse_ip(raw) is not None


def extract_ip_from_host(raw: Any) -> str | None:
    """Extract a valid IP literal from a host, host:port, [ipv6]:port, or URL.

    Does not perform DNS resolution.
    """
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if not candidate:
        return None

    direct = validate_ip(candidate)
    if direct is not None:
        return direct

    to_parse = candidate if "://" in candidate else f"//{candidate}"
    try:
        parsed = urlsplit(to_parse)
        hostname = parsed.hostname
    except ValueError:
        return None

    if not hostname:
        return None
    return validate_ip(hostname)


def extract_hostname(raw: Any) -> str | None:
    """Extract a lowercase hostname (not an IP literal) from a URL or host string."""
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if not candidate:
        return None

    if "://" in candidate:
        try:
            host = urlsplit(candidate).hostname
        except ValueError:
            return None
    elif candidate.startswith("["):
        # Bracketed IPv6 literal, not a DNS hostname.
        return None
    elif ":" in candidate:
        host = candidate.split(":", 1)[0]
    else:
        host = candidate

    if not host:
        return None
    cleaned = host.strip().rstrip(".").lower()
    if not cleaned or is_valid_ip(cleaned):
        return None
    return cleaned


def ip_version(ip: str) -> int:
    """Return 4 or 6 for a valid IP address string."""
    ip_obj = parse_ip(ip)
    if ip_obj is None:
        raise ValueError(f"Invalid IP address: {ip!r}")
    return ip_obj.version


def ip_sort_key(ip: str) -> tuple[int, int]:
    """Sort IPv4 addresses before IPv6 addresses in numeric order."""
    ip_obj = parse_ip(ip)
    if ip_obj is None:
        raise ValueError(f"Invalid IP address: {ip!r}")
    return (ip_obj.version, int(ip_obj))


def sort_ips(ips: Iterable[str]) -> list[str]:
    """Return unique, valid, canonically formatted IP addresses sorted consistently."""
    normalized: set[str] = set()
    for raw in ips:
        valid = validate_ip(raw)
        if valid is not None:
            normalized.add(valid)
    return sorted(normalized, key=ip_sort_key)
