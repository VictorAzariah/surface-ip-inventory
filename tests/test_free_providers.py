"""Mocked unit tests for free no-key providers (URLScan.io, HackerTarget) and fallback."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from surface_ip_inventory import cli
from surface_ip_inventory.config import AppConfig
from surface_ip_inventory.core.dorks import format_google_dorks, generate_google_dorks
from surface_ip_inventory.core.models import AssetRecord, ProviderResult
from surface_ip_inventory.providers.base import BaseProvider
from surface_ip_inventory.providers.certspotter import CertSpotterProvider
from surface_ip_inventory.providers.crtsh import CrtshProvider
from surface_ip_inventory.providers.hackertarget import HackerTargetProvider
from surface_ip_inventory.providers.searxng import SearxngProvider
from surface_ip_inventory.providers.shodan import ShodanProvider
from surface_ip_inventory.providers.urlscan import (
    UrlscanProvider,
    translate_query_for_urlscan,
)


@pytest.mark.parametrize(
    ("raw", "expected_query", "expected_domain"),
    [
        ("example.com", "page.domain:example.com", "example.com"),
        ("203.0.113.10", "page.ip:203.0.113.10", None),
        ("AS64500", "page.asn:AS64500", None),
        ('http.html:"WordPress"', '"WordPress"', None),
        ('body="WordPress"', '"WordPress"', None),
        ("hostname:example.com", "page.domain:example.com", "example.com"),
        ('domain="example.com"', "page.domain:example.com", "example.com"),
        ('http.title:"Login"', 'page.title:"Login"', None),
        ("product:nginx", 'page.server:"nginx"', None),
    ],
)
def test_translate_query_for_urlscan(raw: str, expected_query: str, expected_domain: str | None) -> None:
    q, dom = translate_query_for_urlscan(raw)
    assert q == expected_query
    assert dom == expected_domain


def test_urlscan_search_pagination_and_no_key() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/search/"
        assert "API-Key" not in request.headers
        cursor = request.url.params.get("search_after")
        if not cursor:
            return httpx.Response(
                200,
                json={
                    "total": 2,
                    "results": [
                        {
                            "task": {"domain": "example.com"},
                            "page": {
                                "ip": "203.0.113.10",
                                "domain": "www.example.com",
                                "asn": "AS64500",
                                "asnname": "ACME",
                            },
                            "sort": [100, "id-1"],
                        }
                    ],
                },
            )
        assert cursor == "100,id-1"
        return httpx.Response(200, json={"total": 2, "results": []})

    provider = UrlscanProvider(AppConfig(), sleep_fn=lambda _: None)
    assert provider.is_configured() is True
    assert provider.missing_credentials() == []

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        provider = UrlscanProvider(AppConfig(), client=client, sleep_fn=lambda _: None)
        res = provider.search("page.domain:example.com", max_results=200)

    assert res.total_results == 2
    assert res.truncated is True  # Anonymous cap is 100
    assert res.records[0].ip == "203.0.113.10"
    assert res.records[0].asns == ("AS64500",)
    assert "www.example.com" in res.records[0].domains
    assert not res.errors


def test_hackertarget_hostsearch_csv_and_errors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["q"] == "example.com"
        return httpx.Response(
            200,
            text="www.example.com,203.0.113.10\napi.example.com,203.0.113.11\nbadline\nfoo,not-an-ip\n",
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        provider = HackerTargetProvider(AppConfig(), client=client)
        res = provider.search("example.com", max_results=50)

    assert [r.ip for r in res.records] == ["203.0.113.10", "203.0.113.11"]
    assert res.malformed_record_count == 1
    assert res.invalid_ip_count == 1
    assert not res.errors

    # Non-domain query fails cleanly.
    bad_query = HackerTargetProvider(AppConfig()).search('http.html:"WordPress"', max_results=10)
    assert bad_query.errors and "domain name" in bad_query.errors[0]

    # Plain-text API quota error handled cleanly.
    def quota_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="API count exceeded - Increase Quota with Membership")

    with httpx.Client(transport=httpx.MockTransport(quota_handler)) as client:
        quota_res = HackerTargetProvider(AppConfig(), client=client).search("example.com", max_results=10)
    assert quota_res.errors and "API count exceeded" in quota_res.errors[0]


def test_cli_auto_falls_back_to_free_providers_without_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    monkeypatch.delenv("FOFA_KEY", raising=False)
    monkeypatch.delenv("CENSYS_API_ID", raising=False)
    monkeypatch.delenv("CENSYS_API_SECRET", raising=False)
    monkeypatch.delenv("CENSYS_API_TOKEN", raising=False)
    monkeypatch.delenv("ZOOMEYE_API_KEY", raising=False)

    seen_calls: list[tuple[str, str]] = []

    class _FakeFree(BaseProvider):
        is_free_no_key = True

        def __init__(self, name: str, ips: list[str]):
            super().__init__(AppConfig())
            self.name = name
            self.display_name = f"{name.title()} (Free)"
            self._ips = ips

        def missing_credentials(self) -> list[str]:
            return []

        def search(self, query: str, max_results: int, *, stop_event=None) -> ProviderResult:
            seen_calls.append((self.name, query))
            return ProviderResult(
                provider=self.name,
                display_name=self.display_name,
                query=query,
                total_results=len(self._ips),
                records=[AssetRecord(ip=ip, provider=self.name) for ip in self._ips],
            )

    monkeypatch.setattr(
        cli,
        "build_providers",
        lambda cfg: {
            "shodan": ShodanProvider(cfg),
            "urlscan": _FakeFree("urlscan", ["203.0.113.10", "203.0.113.20"]),
            "hackertarget": _FakeFree("hackertarget", ["203.0.113.10", "203.0.113.30"]),
            "crtsh": _FakeFree("crtsh", ["203.0.113.40"]),
            "certspotter": _FakeFree("certspotter", ["203.0.113.30", "203.0.113.50"]),
        },
    )

    out_txt = tmp_path / "results" / "ips.txt"
    code = cli.main(
        [
            "collect",
            "--provider",
            "shodan",
            "--query",
            "hostname:example.com",
            "--output",
            str(out_txt),
            "--authorized",
        ]
    )
    stdout = capsys.readouterr().out

    assert code == 0
    assert seen_calls == [
        ("urlscan", "page.domain:example.com"),
        ("hackertarget", "example.com"),
        ("crtsh", "example.com"),
        ("certspotter", "example.com"),
    ]
    assert out_txt.read_text(encoding="utf-8").splitlines() == [
        "203.0.113.10",
        "203.0.113.20",
        "203.0.113.30",
        "203.0.113.40",
        "203.0.113.50",
    ]
    assert "Urlscan (Free)" in stdout
    assert "Hackertarget (Free)" in stdout
    assert "Crtsh (Free)" in stdout
    assert "Certspotter (Free)" in stdout
    assert "Google Dork Suggestions" in stdout


def test_urlscan_warns_when_hitting_anonymous_100_row_cap() -> None:
    rows = [
        {
            "task": {"domain": f"site{i % 5}.example.com"},
            "page": {"ip": f"203.0.113.{i % 5 + 1}", "domain": f"site{i % 5}.example.com"},
            "sort": [1000 - i, f"id-{i}"],
        }
        for i in range(100)
    ]

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"total": 5000, "results": rows})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = UrlscanProvider(AppConfig(), client=client, sleep_fn=lambda _: None).search(
            "php", max_results=100
        )

    assert len(res.records) == 100
    assert res.truncated is True
    assert any("anonymous limit of 100" in w for w in res.warnings)
    assert any("--urlscan-key" in w for w in res.warnings)


def test_crtsh_and_certspotter_ct_logs_with_mocked_dns() -> None:
    def crtsh_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["q"] == "%.example.com"
        assert request.url.params["output"] == "json"
        return httpx.Response(
            200,
            json=[
                {"name_value": "*.example.com\napi.example.com\nother.org"},
                {"name_value": "www.example.com"},
            ],
        )

    def resolver(host: str) -> list[str]:
        return {
            "example.com": ["203.0.113.1"],
            "api.example.com": ["203.0.113.2"],
            "www.example.com": ["203.0.113.3"],
        }.get(host, [])

    with httpx.Client(transport=httpx.MockTransport(crtsh_handler)) as client:
        res = CrtshProvider(AppConfig(), client=client, resolver_fn=resolver).search("example.com", 50)
    assert [r.ip for r in res.records] == ["203.0.113.1", "203.0.113.2", "203.0.113.3"]
    assert not res.errors

    def cs_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["domain"] == "example.com"
        return httpx.Response(
            200,
            json=[{"dns_names": ["api.example.com", "evil-example.com"]}],
        )

    with httpx.Client(transport=httpx.MockTransport(cs_handler)) as client:
        cs_res = CertSpotterProvider(AppConfig(), client=client, resolver_fn=resolver).search(
            "example.com", 50
        )
    assert [r.ip for r in cs_res.records] == ["203.0.113.2"]
    assert not cs_res.errors


def test_searxng_dork_api_and_google_dork_generator() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/search"
        assert request.url.params["format"] == "json"
        if request.url.params.get("pageno") != "1":
            return httpx.Response(200, json={"results": []})
        return httpx.Response(
            200,
            json={
                "results": [
                    {"url": "https://blog.example.com/index.php"},
                    {"url": "http://203.0.113.99/login.php"},
                ]
            },
        )

    cfg = AppConfig(searxng_url="http://localhost:8080")
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = SearxngProvider(
            cfg,
            client=client,
            resolver_fn=lambda host: ["203.0.113.88"] if host == "blog.example.com" else [],
        ).search("inurl:.php", max_results=20)
    assert [r.ip for r in res.records] == ["203.0.113.88", "203.0.113.99"]
    assert not res.errors

    # Google dork generator produces manual copy-paste dorks (no scraping).
    assert "site:example.com" in generate_google_dorks("example.com")
    assert "inurl:.php" in generate_google_dorks("php")
    assert "intentionally disabled" in format_google_dorks("php")
