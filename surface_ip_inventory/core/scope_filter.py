"""Mandatory authorized-scope loading and filtering for CIDRs, ASNs, and domains."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from surface_ip_inventory.core.ip_validator import is_valid_ip, parse_ip
from surface_ip_inventory.core.models import AssetRecord

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Guard against unrestricted internet-wide scopes such as 0.0.0.0/0 or 0.0.0.0/1.
MIN_IPV4_PREFIX = 8
MIN_IPV6_PREFIX = 16

_ASN_RE = re.compile(r"^(?:AS)?(\d+)$", re.IGNORECASE)
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class ScopeError(ValueError):
    """Raised when the mandatory scope configuration file is missing or invalid."""


def normalize_asn(raw: Any) -> str | None:
    """Normalize an ASN value to canonical uppercase form (e.g. 'AS64500')."""
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        number = raw
    elif isinstance(raw, str):
        match = _ASN_RE.match(raw.strip())
        if not match:
            return None
        number = int(match.group(1))
    else:
        return None

    if number <= 0 or number > 4_294_967_295:
        return None
    return f"AS{number}"


def normalize_domain(raw: Any) -> str | None:
    """Normalize and strictly validate a domain/hostname string.

    Strips a leading wildcard marker (`*.`) and trailing dot. Rejects bare TLDs,
    wildcards, IP literals, and invalid DNS labels.
    """
    if not isinstance(raw, str):
        return None
    candidate = raw.strip().lower().rstrip(".")
    if candidate.startswith("*."):
        candidate = candidate[2:]
    if not candidate or "*" in candidate or len(candidate) > 253:
        return None
    if is_valid_ip(candidate):
        return None
    labels = candidate.split(".")
    if len(labels) < 2:
        return None
    if not all(_DOMAIN_LABEL_RE.match(label) for label in labels):
        return None
    return candidate


def _parse_cidr(raw: Any) -> IPNetwork:
    if not isinstance(raw, str) or not raw.strip():
        raise ScopeError(f"Invalid CIDR entry: {raw!r}")
    candidate = raw.strip()
    try:
        network = ipaddress.ip_network(candidate, strict=False)
    except ValueError as exc:
        raise ScopeError(f"Invalid CIDR entry {raw!r}: {exc}") from exc

    if network.version == 4 and network.prefixlen < MIN_IPV4_PREFIX:
        raise ScopeError(
            f"CIDR {network} is too broad (minimum allowed IPv4 prefix length is /{MIN_IPV4_PREFIX}). "
            "Specify only authorized network ranges."
        )
    if network.version == 6 and network.prefixlen < MIN_IPV6_PREFIX:
        raise ScopeError(
            f"CIDR {network} is too broad (minimum allowed IPv6 prefix length is /{MIN_IPV6_PREFIX}). "
            "Specify only authorized network ranges."
        )
    return network


@dataclass(frozen=True)
class ScopeFilter:
    """Authorized target scope containing validated CIDRs, ASNs, and domains."""

    cidrs: tuple[IPNetwork, ...]
    asns: frozenset[str]
    domains: tuple[str, ...]

    @classmethod
    def from_dict(cls, data: Any) -> ScopeFilter:
        """Build a ScopeFilter from a decoded JSON dictionary."""
        if not isinstance(data, dict):
            raise ScopeError("Scope file must contain a JSON object with cidrs, asns, and/or domains.")

        raw_cidrs = data.get("cidrs", [])
        raw_asns = data.get("asns", [])
        raw_domains = data.get("domains", [])

        if not isinstance(raw_cidrs, list):
            raise ScopeError("Scope field 'cidrs' must be a list of CIDR strings.")
        if not isinstance(raw_asns, list):
            raise ScopeError("Scope field 'asns' must be a list of ASN strings or integers.")
        if not isinstance(raw_domains, list):
            raise ScopeError("Scope field 'domains' must be a list of domain strings.")

        parsed_cidrs: list[IPNetwork] = []
        seen_cidrs: set[str] = set()
        for entry in raw_cidrs:
            network = _parse_cidr(entry)
            key = str(network)
            if key not in seen_cidrs:
                seen_cidrs.add(key)
                parsed_cidrs.append(network)

        parsed_asns: set[str] = set()
        for entry in raw_asns:
            asn = normalize_asn(entry)
            if asn is None:
                raise ScopeError(f"Invalid ASN entry: {entry!r}")
            parsed_asns.add(asn)

        parsed_domains: list[str] = []
        seen_domains: set[str] = set()
        for entry in raw_domains:
            domain = normalize_domain(entry)
            if domain is None:
                raise ScopeError(
                    f"Invalid domain entry {entry!r}. Use concrete domains such as 'example.com'."
                )
            if domain not in seen_domains:
                seen_domains.add(domain)
                parsed_domains.append(domain)

        if not parsed_cidrs and not parsed_asns and not parsed_domains:
            raise ScopeError(
                "Scope file must contain at least one valid entry in 'cidrs', 'asns', or 'domains'."
            )

        return cls(
            cidrs=tuple(parsed_cidrs),
            asns=frozenset(parsed_asns),
            domains=tuple(sorted(parsed_domains)),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> ScopeFilter:
        """Load and validate scope.json from disk."""
        scope_path = Path(path)
        if not scope_path.exists():
            raise ScopeError(f"Scope file not found: {scope_path}")
        if not scope_path.is_file():
            raise ScopeError(f"Scope path is not a file: {scope_path}")
        try:
            content = scope_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ScopeError(f"Could not read scope file {scope_path}: {exc}") from exc
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ScopeError(f"Scope file {scope_path} contains invalid JSON: {exc}") from exc
        return cls.from_dict(data)

    def match_ip(self, ip: str) -> list[str]:
        """Return CIDR match labels for an IP address."""
        ip_obj = parse_ip(ip)
        if ip_obj is None:
            return []
        matches: list[str] = []
        for network in self.cidrs:
            if ip_obj.version == network.version and ip_obj in network:
                matches.append(f"cidr:{network}")
        return matches

    def match_asns(self, asns: tuple[str, ...] | list[str]) -> list[str]:
        """Return ASN match labels for an asset record's ASNs."""
        if not self.asns:
            return []
        matches: list[str] = []
        seen: set[str] = set()
        for raw in asns:
            normalized = normalize_asn(raw)
            if normalized and normalized in self.asns and normalized not in seen:
                seen.add(normalized)
                matches.append(f"asn:{normalized}")
        return matches

    def match_domains(self, domains: tuple[str, ...] | list[str]) -> list[str]:
        """Return domain match labels for an asset record's domains/hostnames."""
        if not self.domains:
            return []
        matches: list[str] = []
        seen: set[str] = set()
        for raw in domains:
            candidate = normalize_domain(raw)
            if not candidate:
                continue
            for allowed in self.domains:
                if (candidate == allowed or candidate.endswith(f".{allowed}")) and allowed not in seen:
                    seen.add(allowed)
                    matches.append(f"domain:{allowed}")
        return matches

    def check_record(self, record: AssetRecord) -> list[str]:
        """Return all matching scope reasons for a record, or [] if out of scope."""
        matches = self.match_ip(record.ip)
        matches.extend(self.match_asns(record.asns))
        matches.extend(self.match_domains(record.domains))
        return matches

    def is_in_scope(self, record: AssetRecord) -> bool:
        """Return True if the record matches at least one authorized scope rule."""
        return bool(self.check_record(record))

    def summary_dict(self) -> dict[str, list[str]]:
        """Return a JSON-serializable summary of authorized scope entries."""
        return {
            "cidrs": [str(network) for network in self.cidrs],
            "asns": sorted(self.asns),
            "domains": list(self.domains),
        }

    def format_summary(self) -> str:
        """Return a readable multi-line summary of the loaded scope."""
        parts: list[str] = []
        if self.cidrs:
            parts.append(f"  CIDRs   : {', '.join(str(n) for n in self.cidrs)}")
        if self.asns:
            parts.append(f"  ASNs    : {', '.join(sorted(self.asns))}")
        if self.domains:
            parts.append(f"  Domains : {', '.join(self.domains)}")
        return "\n".join(parts)
