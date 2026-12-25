"""Bounded passive hostname-to-IP resolution helper (OS DNS resolver only)."""

from __future__ import annotations

import socket
from collections.abc import Callable

from surface_ip_inventory.core.ip_validator import validate_ip

ResolverFn = Callable[[str], list[str]]


def default_dns_resolver(hostname: str) -> list[str]:
    """Resolve a hostname to IPv4/IPv6 addresses using the OS DNS resolver."""
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        return []
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        valid = validate_ip(str(sockaddr[0]))
        if valid and valid not in seen:
            seen.add(valid)
            ips.append(valid)
    return ips
