"""Cross-page and cross-provider deduplication, count aggregation, and scope filtering."""

from __future__ import annotations

from dataclasses import dataclass, field

from surface_ip_inventory.core.ip_validator import ip_sort_key, ip_version, validate_ip
from surface_ip_inventory.core.models import ConsolidatedIP, ProviderResult, ProviderStats
from surface_ip_inventory.core.scope_filter import ScopeFilter, normalize_asn, normalize_domain


@dataclass
class _MergedEntry:
    ip: str
    asns: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)
    orgs: set[str] = field(default_factory=set)
    api_facet_count: int | None = None
    observed_records: int = 0


@dataclass
class _GlobalEntry:
    ip: str
    providers: set[str] = field(default_factory=set)
    provider_facet_counts: dict[str, int] = field(default_factory=dict)
    observed_records: int = 0
    scope_matches: set[str] = field(default_factory=set)
    asns: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)
    orgs: set[str] = field(default_factory=set)


@dataclass
class AggregationResult:
    """Aggregated output produced by deduplicating and scope-filtering provider results."""

    ips: list[ConsolidatedIP]
    provider_stats: list[ProviderStats]
    total_duplicates_removed: int
    cross_provider_duplicates: int
    total_out_of_scope_unique_ips: int
    total_out_of_scope_records: int
    total_invalid_ips: int


def _merge_record_metadata(target: _MergedEntry, *, asns, domains, ports, org, api_facet_count) -> None:
    for raw_asn in asns:
        normalized = normalize_asn(raw_asn)
        if normalized:
            target.asns.add(normalized)
    for raw_domain in domains:
        normalized = normalize_domain(raw_domain)
        if normalized:
            target.domains.add(normalized)
    for port in ports:
        if isinstance(port, int) and not isinstance(port, bool) and 0 < port <= 65535:
            target.ports.add(port)
    if isinstance(org, str) and org.strip():
        target.orgs.add(org.strip())
    if isinstance(api_facet_count, int) and not isinstance(api_facet_count, bool) and api_facet_count >= 0:
        if target.api_facet_count is None or api_facet_count > target.api_facet_count:
            target.api_facet_count = api_facet_count


def _derive_provider_status(result: ProviderResult, has_usable_data: bool) -> str:
    if result.interrupted:
        return "interrupted"
    if result.errors and not has_usable_data:
        return "failed"
    if result.errors:
        return "partial"
    return "ok"


def deduplicate_and_filter(
    results: list[ProviderResult],
    scope: ScopeFilter | None = None,
    *,
    top_n: int = 10,
) -> AggregationResult:
    """Deduplicate records across pages/providers and optionally filter by scope.

    When `scope` is None, all validated IPs are kept and tagged as `unscoped`.
    Per-IP matching counts are preserved strictly from official API facet responses.
    Counts are never fabricated when an API does not supply them.
    """
    global_entries: dict[str, _GlobalEntry] = {}
    provider_stats_list: list[ProviderStats] = []

    within_provider_dups_total = 0
    cross_provider_dups_total = 0
    total_out_of_scope_unique = 0
    total_out_of_scope_records = 0
    total_invalid_ips = 0

    for result in results:
        seen_in_provider: dict[str, _MergedEntry] = {}
        invalid_ips = result.invalid_ip_count
        dup_count = 0

        for record in result.records:
            canonical_ip = validate_ip(record.ip)
            if canonical_ip is None:
                invalid_ips += 1
                continue

            entry = seen_in_provider.get(canonical_ip)
            if entry is None:
                entry = _MergedEntry(ip=canonical_ip)
                seen_in_provider[canonical_ip] = entry
            else:
                dup_count += 1

            entry.observed_records += 1
            _merge_record_metadata(
                entry,
                asns=record.asns,
                domains=record.domains,
                ports=record.ports,
                org=record.org,
                api_facet_count=record.api_facet_count,
            )

        # Merge official API facet counts without inflating duplicate match counts.
        for facet in result.facet_entries:
            canonical_ip = validate_ip(facet.ip)
            if canonical_ip is None:
                invalid_ips += 1
                continue
            entry = seen_in_provider.get(canonical_ip)
            if entry is None:
                entry = _MergedEntry(ip=canonical_ip)
                seen_in_provider[canonical_ip] = entry
            _merge_record_metadata(
                entry,
                asns=(),
                domains=(),
                ports=(),
                org=None,
                api_facet_count=facet.count,
            )

        in_scope_entries: list[tuple[_MergedEntry, list[str]]] = []
        oos_unique = 0
        oos_records = 0

        for entry in seen_in_provider.values():
            if scope is None:
                in_scope_entries.append((entry, ["unscoped"]))
                continue
            matches = scope.match_ip(entry.ip)
            matches.extend(scope.match_asns(sorted(entry.asns)))
            matches.extend(scope.match_domains(sorted(entry.domains)))
            if matches:
                in_scope_entries.append((entry, matches))
            else:
                oos_unique += 1
                oos_records += max(entry.observed_records, 1) if entry.observed_records == 0 else entry.observed_records

        for entry, matches in in_scope_entries:
            global_entry = global_entries.get(entry.ip)
            if global_entry is None:
                global_entry = _GlobalEntry(ip=entry.ip)
                global_entries[entry.ip] = global_entry
            else:
                cross_provider_dups_total += 1

            global_entry.providers.add(result.provider)
            if entry.api_facet_count is not None:
                global_entry.provider_facet_counts[result.provider] = entry.api_facet_count
            global_entry.observed_records += entry.observed_records
            global_entry.scope_matches.update(matches)
            global_entry.asns.update(entry.asns)
            global_entry.domains.update(entry.domains)
            global_entry.ports.update(entry.ports)
            global_entry.orgs.update(entry.orgs)

        has_api_facet_counts = any(e.api_facet_count is not None for e, _ in in_scope_entries)
        if has_api_facet_counts:
            ranked = sorted(
                in_scope_entries,
                key=lambda pair: (
                    -(pair[0].api_facet_count if pair[0].api_facet_count is not None else -1),
                    ip_sort_key(pair[0].ip),
                ),
            )
        else:
            ranked = sorted(in_scope_entries, key=lambda pair: ip_sort_key(pair[0].ip))

        top_ips = [(entry.ip, entry.api_facet_count) for entry, _ in ranked[:top_n]]

        has_usable_data = bool(seen_in_provider) or result.total_results is not None
        status = _derive_provider_status(result, has_usable_data)

        within_provider_dups_total += dup_count
        total_out_of_scope_unique += oos_unique
        total_out_of_scope_records += oos_records
        total_invalid_ips += invalid_ips

        provider_stats_list.append(
            ProviderStats(
                provider=result.provider,
                display_name=result.display_name,
                query=result.query,
                status=status,
                total_results=result.total_results,
                pages_fetched=result.pages_fetched,
                raw_records=len(result.records),
                invalid_ips=invalid_ips,
                malformed_records=result.malformed_record_count,
                duplicate_records=dup_count,
                in_scope_unique_ips=len(in_scope_entries),
                out_of_scope_unique_ips=oos_unique,
                out_of_scope_records=oos_records,
                truncated=result.truncated,
                has_api_facet_counts=has_api_facet_counts,
                top_ips=top_ips,
                errors=list(result.errors),
                warnings=list(result.warnings),
            )
        )

    consolidated: list[ConsolidatedIP] = []
    for ip_str in sorted(global_entries, key=ip_sort_key):
        g = global_entries[ip_str]
        facet_values = list(g.provider_facet_counts.values())
        consolidated.append(
            ConsolidatedIP(
                ip=ip_str,
                ip_version=ip_version(ip_str),
                providers=sorted(g.providers),
                provider_facet_counts=dict(sorted(g.provider_facet_counts.items())),
                max_api_facet_count=max(facet_values) if facet_values else None,
                total_api_facet_count=sum(facet_values) if facet_values else None,
                observed_records=g.observed_records,
                scope_matches=sorted(g.scope_matches),
                asns=sorted(g.asns),
                domains=sorted(g.domains),
                ports=sorted(g.ports),
                orgs=sorted(g.orgs),
            )
        )

    return AggregationResult(
        ips=consolidated,
        provider_stats=provider_stats_list,
        total_duplicates_removed=within_provider_dups_total + cross_provider_dups_total,
        cross_provider_duplicates=cross_provider_dups_total,
        total_out_of_scope_unique_ips=total_out_of_scope_unique,
        total_out_of_scope_records=total_out_of_scope_records,
        total_invalid_ips=total_invalid_ips,
    )
