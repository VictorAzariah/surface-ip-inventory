"""Unit tests for core.deduplicator."""

from __future__ import annotations

from surface_ip_inventory.core.deduplicator import deduplicate_and_filter
from surface_ip_inventory.core.models import AssetRecord, FacetEntry, ProviderResult
from surface_ip_inventory.core.scope_filter import ScopeFilter


def test_deduplicate_counts_and_no_fabricated_facet_counts() -> None:
    scope = ScopeFilter.from_dict(
        {
            "cidrs": ["203.0.113.0/24", "2001:db8::/32"],
            "asns": ["AS64500"],
            "domains": ["example.com"],
        }
    )

    shodan = ProviderResult(
        provider="shodan",
        display_name="Shodan",
        query='http.html:"WordPress"',
        total_results=100,
        records=[
            AssetRecord(ip="203.0.113.10", provider="shodan", ports=(80,)),
            AssetRecord(ip="203.0.113.10", provider="shodan", ports=(443,)),
            AssetRecord(ip="2001:0db8::0001", provider="shodan", ports=(443,)),
            AssetRecord(ip="192.0.2.5", provider="shodan", ports=(80,)),
            AssetRecord(ip="bad-ip", provider="shodan"),
        ],
        facet_entries=[
            FacetEntry(ip="203.0.113.10", count=7),
            FacetEntry(ip="203.0.113.2", count=15),
            FacetEntry(ip="192.0.2.9", count=30),
        ],
    )
    fofa = ProviderResult(
        provider="fofa",
        display_name="FOFA",
        query='body="WordPress"',
        total_results=50,
        records=[
            AssetRecord(ip="203.0.113.10", provider="fofa", ports=(8080,), asns=("AS64500",)),
            AssetRecord(ip="2001:db8::1", provider="fofa", ports=(80,)),
            AssetRecord(ip="198.51.100.77", provider="fofa", domains=("app.example.com",)),
        ],
    )

    agg = deduplicate_and_filter([shodan, fofa], scope, top_n=10)
    by_ip = {item.ip: item for item in agg.ips}

    assert [item.ip for item in agg.ips] == [
        "198.51.100.77",
        "203.0.113.2",
        "203.0.113.10",
        "2001:db8::1",
    ]
    assert agg.cross_provider_duplicates == 2  # 203.0.113.10 and 2001:db8::1
    assert agg.total_duplicates_removed == 3  # 1 within Shodan + 2 cross-provider
    assert agg.total_out_of_scope_unique_ips == 2  # 192.0.2.5 and 192.0.2.9
    assert agg.total_invalid_ips == 1

    # Official API facet counts preserved accurately.
    assert by_ip["203.0.113.2"].max_api_facet_count == 15
    assert by_ip["203.0.113.10"].max_api_facet_count == 7
    assert by_ip["203.0.113.10"].providers == ["fofa", "shodan"]
    assert by_ip["203.0.113.10"].ports == [80, 443, 8080]

    # No fabricated facet counts when API does not supply them.
    assert by_ip["198.51.100.77"].max_api_facet_count is None
    assert by_ip["2001:db8::1"].max_api_facet_count is None

    shodan_stat, fofa_stat = agg.provider_stats
    assert shodan_stat.has_api_facet_counts is True
    assert shodan_stat.top_ips[0] == ("203.0.113.2", 15)
    assert shodan_stat.top_ips[1] == ("203.0.113.10", 7)
    assert fofa_stat.has_api_facet_counts is False
    assert all(count is None for _, count in fofa_stat.top_ips)


def test_ipv4_mapped_and_ipv6_case_variants_never_duplicate() -> None:
    scope = ScopeFilter.from_dict(
        {"cidrs": ["203.0.113.0/24", "2001:db8::/32"]}
    )
    shodan = ProviderResult(
        provider="shodan",
        display_name="Shodan",
        query='http.html:"WordPress"',
        total_results=4,
        records=[
            AssetRecord(ip="203.0.113.10", provider="shodan"),
            AssetRecord(ip="::ffff:203.0.113.10", provider="shodan"),
            AssetRecord(ip="2001:0DB8:0000:0000::000A", provider="shodan"),
        ],
        facet_entries=[
            FacetEntry(ip="::FFFF:203.0.113.10", count=6),
        ],
    )
    fofa = ProviderResult(
        provider="fofa",
        display_name="FOFA",
        query='body="WordPress"',
        total_results=2,
        records=[
            AssetRecord(ip="203.0.113.10", provider="fofa"),
            AssetRecord(ip="2001:db8::a", provider="fofa"),
        ],
    )

    agg = deduplicate_and_filter([shodan, fofa], scope)
    ips = [item.ip for item in agg.ips]

    assert ips == ["203.0.113.10", "2001:db8::a"]
    assert len(ips) == len(set(ips))
    assert agg.cross_provider_duplicates == 2
    assert agg.total_duplicates_removed == 3


def test_unscoped_deduplication_keeps_all_valid_ips() -> None:
    shodan = ProviderResult(
        provider="shodan",
        display_name="Shodan",
        query='http.html:"WordPress"',
        total_results=3,
        records=[
            AssetRecord(ip="203.0.113.10", provider="shodan"),
            AssetRecord(ip="192.0.2.99", provider="shodan"),
            AssetRecord(ip="::ffff:192.0.2.99", provider="shodan"),
            AssetRecord(ip="bad-ip", provider="shodan"),
        ],
    )
    agg = deduplicate_and_filter([shodan], scope=None)
    assert [item.ip for item in agg.ips] == ["192.0.2.99", "203.0.113.10"]
    assert agg.total_out_of_scope_unique_ips == 0
    assert agg.total_duplicates_removed == 1
    assert agg.total_invalid_ips == 1
    assert all(item.scope_matches == ["unscoped"] for item in agg.ips)

