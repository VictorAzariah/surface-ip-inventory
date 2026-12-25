"""Shared data models for provider results, deduplication, and export."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class FacetEntry:
    """Per-IP matching count reported directly by a provider's official API."""

    ip: str
    count: int


@dataclass
class AssetRecord:
    """Single asset observation returned by a provider API."""

    ip: str
    provider: str
    asns: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    org: str | None = None
    api_facet_count: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ProviderResult:
    """Raw collection outcome returned by a single provider adapter."""

    provider: str
    display_name: str
    query: str
    total_results: int | None = None
    records: list[AssetRecord] = field(default_factory=list)
    facet_entries: list[FacetEntry] = field(default_factory=list)
    invalid_ip_count: int = 0
    malformed_record_count: int = 0
    pages_fetched: int = 0
    truncated: bool = False
    interrupted: bool = False
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class ConsolidatedIP:
    """Deduplicated, validated, in-scope IP aggregated across providers."""

    ip: str
    ip_version: int
    providers: list[str]
    provider_facet_counts: dict[str, int]
    max_api_facet_count: int | None
    total_api_facet_count: int | None
    observed_records: int
    scope_matches: list[str]
    asns: list[str]
    domains: list[str]
    ports: list[int]
    orgs: list[str]


@dataclass
class ProviderStats:
    """Summary statistics for one provider run."""

    provider: str
    display_name: str
    query: str
    status: str  # ok | partial | failed | skipped | interrupted
    total_results: int | None
    pages_fetched: int
    raw_records: int
    invalid_ips: int
    malformed_records: int
    duplicate_records: int
    in_scope_unique_ips: int
    out_of_scope_unique_ips: int
    out_of_scope_records: int
    truncated: bool
    has_api_facet_counts: bool
    top_ips: list[tuple[str, int | None]]
    errors: list[str]
    warnings: list[str]


@dataclass
class CollectionSummary:
    """Complete summary of a collection run across all selected providers."""

    started_at: str
    finished_at: str
    scope_path: str | None
    scope_summary: dict[str, Any]
    output_txt: str
    output_csv: str
    output_json: str
    output_errors_log: str
    total_unique_ips: int
    total_duplicates_removed: int
    cross_provider_duplicates: int
    total_out_of_scope_unique_ips: int
    total_out_of_scope_records: int
    total_invalid_ips: int
    provider_stats: list[ProviderStats]
    ips: list[ConsolidatedIP]
    errors: list[dict[str, str]]
    interrupted: bool = False
