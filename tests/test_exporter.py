"""Unit tests for core.exporter."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from surface_ip_inventory.core.exporter import export_results, format_terminal_summary
from surface_ip_inventory.core.models import CollectionSummary, ConsolidatedIP, ProviderStats


def _sample_summary(tmp_path: Path) -> CollectionSummary:
    out_dir = tmp_path / "results"
    return CollectionSummary(
        started_at="2026-12-25T12:00:00+00:00",
        finished_at="2026-12-25T12:00:05+00:00",
        scope_path="scope.json",
        scope_summary={"cidrs": ["203.0.113.0/24"], "asns": [], "domains": []},
        output_txt=str(out_dir / "ips.txt"),
        output_csv=str(out_dir / "summary.csv"),
        output_json=str(out_dir / "summary.json"),
        output_errors_log=str(out_dir / "errors.log"),
        total_unique_ips=3,
        total_duplicates_removed=2,
        cross_provider_duplicates=1,
        total_out_of_scope_unique_ips=4,
        total_out_of_scope_records=5,
        total_invalid_ips=1,
        provider_stats=[
            ProviderStats(
                provider="shodan",
                display_name="Shodan",
                query='http.html:"WordPress"',
                status="ok",
                total_results=100,
                pages_fetched=1,
                raw_records=5,
                invalid_ips=1,
                malformed_records=0,
                duplicate_records=1,
                in_scope_unique_ips=2,
                out_of_scope_unique_ips=4,
                out_of_scope_records=5,
                truncated=False,
                has_api_facet_counts=True,
                top_ips=[("203.0.113.10", 12), ("203.0.113.2", 4)],
                errors=[],
                warnings=[],
            ),
            ProviderStats(
                provider="fofa",
                display_name="FOFA",
                query='body="WordPress"',
                status="partial",
                total_results=20,
                pages_fetched=1,
                raw_records=2,
                invalid_ips=0,
                malformed_records=0,
                duplicate_records=0,
                in_scope_unique_ips=1,
                out_of_scope_unique_ips=0,
                out_of_scope_records=0,
                truncated=False,
                has_api_facet_counts=False,
                top_ips=[("2001:db8::1", None)],
                errors=["HTTP 429: rate limit exceeded"],
                warnings=[],
            ),
        ],
        ips=[
            ConsolidatedIP(
                ip="203.0.113.10",
                ip_version=4,
                providers=["shodan"],
                provider_facet_counts={"shodan": 12},
                max_api_facet_count=12,
                total_api_facet_count=12,
                observed_records=2,
                scope_matches=["cidr:203.0.113.0/24"],
                asns=["AS64500"],
                domains=["example.com"],
                ports=[80, 443],
                orgs=["Acme"],
            ),
            ConsolidatedIP(
                ip="203.0.113.2",
                ip_version=4,
                providers=["shodan"],
                provider_facet_counts={"shodan": 4},
                max_api_facet_count=4,
                total_api_facet_count=4,
                observed_records=1,
                scope_matches=["cidr:203.0.113.0/24"],
                asns=[],
                domains=[],
                ports=[80],
                orgs=[],
            ),
            ConsolidatedIP(
                ip="2001:0db8::0001",
                ip_version=6,
                providers=["fofa"],
                provider_facet_counts={},
                max_api_facet_count=None,
                total_api_facet_count=None,
                observed_records=1,
                scope_matches=["cidr:2001:db8::/32"],
                asns=[],
                domains=[],
                ports=[443],
                orgs=[],
            ),
        ],
        errors=[{"provider": "fofa", "message": "HTTP 429: rate limit exceeded"}],
    )


def test_export_results_creates_clean_txt_and_supporting_files(tmp_path: Path) -> None:
    summary = _sample_summary(tmp_path)
    export_results(summary)

    txt_path = Path(summary.output_txt)
    assert txt_path.read_text(encoding="utf-8") == (
        "203.0.113.2\n"
        "203.0.113.10\n"
        "2001:db8::1\n"
    )

    csv_path = Path(summary.output_csv)
    with csv_path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 3
    assert rows[0]["ip"] == "203.0.113.10"
    assert rows[0]["api_facet_count"] == "12"
    assert rows[2]["api_facet_count"] == ""  # Never fabricated

    json_path = Path(summary.output_json)
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["totals"]["unique_in_scope_ips"] == 3
    assert data["totals"]["error_count"] == 1

    log_path = Path(summary.output_errors_log)
    log_text = log_path.read_text(encoding="utf-8")
    assert "[fofa] HTTP 429: rate limit exceeded" in log_text


def test_format_terminal_summary_matches_reference_layout(tmp_path: Path) -> None:
    summary = _sample_summary(tmp_path)
    rendered = format_terminal_summary(summary)

    assert "External Attack-Surface OSINT Collector" in rendered
    assert "I N V E N T O R Y" in rendered
    assert "Provider       : Shodan" in rendered
    assert 'Search Query   : http.html:"WordPress"' in rendered
    assert "Total Results  : 100" in rendered
    assert "Top Matching IPs:" in rendered
    assert "203.0.113.10             12" in rendered
    assert "2001:db8::1              N/A" in rendered
    assert summary.output_txt in rendered

    plain = format_terminal_summary(summary, include_banner=False)
    assert "OSINT IP COLLECTION TOOL" in plain
    assert "I N V E N T O R Y" not in plain


def test_export_results_append_merges_and_prevents_duplicates(tmp_path: Path) -> None:
    summary = _sample_summary(tmp_path)
    txt_path = Path(summary.output_txt)
    txt_path.parent.mkdir(parents=True, exist_ok=True)
    txt_path.write_text(
        "203.0.113.10\n"
        "::ffff:203.0.113.2\n"
        "2001:0DB8::0001\n"
        "203.0.113.50\n"
        "not-an-ip\n"
        "203.0.113.50\n",
        encoding="utf-8",
    )

    written, skipped = export_results(summary, append_txt=True)
    lines = txt_path.read_text(encoding="utf-8").splitlines()

    assert skipped == 1
    assert written == 4
    assert lines == [
        "203.0.113.2",
        "203.0.113.10",
        "203.0.113.50",
        "2001:db8::1",
    ]
    assert len(lines) == len(set(lines))

