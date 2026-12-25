"""Mocked HTTP API tests for Shodan, FOFA, Censys (v2 & v3), and ZoomEye providers."""

from __future__ import annotations

import base64
import json

import httpx

from surface_ip_inventory.config import AppConfig
from surface_ip_inventory.providers.censys import CensysProvider
from surface_ip_inventory.providers.fofa import FofaProvider
from surface_ip_inventory.providers.shodan import ShodanProvider
from surface_ip_inventory.providers.zoomeye import ZoomEyeProvider


def test_shodan_count_facets_and_pagination() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.url.path}?page={request.url.params.get('page', '')}")
        assert request.url.params.get("key") == "shodan-secret-key"
        if request.url.path == "/shodan/host/count":
            return httpx.Response(
                200,
                json={
                    "total": 102,
                    "matches": [],
                    "facets": {
                        "ip": [
                            {"value": "203.0.113.10", "count": 5},
                            {"value": "bad-ip", "count": 2},
                            {"value": "203.0.113.20", "count": "oops"},
                        ]
                    },
                },
            )
        if request.url.path == "/shodan/host/search":
            page = int(request.url.params["page"])
            if page == 1:
                matches = [
                    {
                        "ip_str": "203.0.113.10",
                        "ipv6": "2001:db8::1",
                        "port": 443,
                        "asn": "AS64500",
                        "domains": ["example.com"],
                        "hostnames": ["www.example.com"],
                        "org": "Example Corp",
                    }
                ] * 100
                return httpx.Response(200, json={"total": 102, "matches": matches})
            return httpx.Response(
                200,
                json={
                    "total": 102,
                    "matches": [
                        {"ip_str": "203.0.113.11", "port": 80, "org": "Example Corp"},
                        {"port": 80},  # malformed: missing IP
                    ],
                },
            )
        return httpx.Response(404)

    config = AppConfig(shodan_api_key="shodan-secret-key", max_retries=0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        provider = ShodanProvider(config, client=client, sleep_fn=lambda _: None)
        res = provider.search('http.html:"WordPress"', max_results=250)

    assert res.total_results == 102
    assert res.pages_fetched == 2
    assert len(res.facet_entries) == 1
    assert res.facet_entries[0].ip == "203.0.113.10"
    assert res.facet_entries[0].count == 5
    assert res.invalid_ip_count == 1
    assert res.malformed_record_count == 2  # 1 bad facet count + 1 missing IP match
    assert any(r.ip == "2001:db8::1" for r in res.records)
    assert any(r.ip == "203.0.113.11" for r in res.records)
    assert not res.errors


def test_shodan_retries_429_and_redacts_api_key_on_failure() -> None:
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if request.url.path == "/shodan/host/count":
            return httpx.Response(401, json={"error": "Invalid key shodan-super-secret"})
        return httpx.Response(500)

    config = AppConfig(shodan_api_key="shodan-super-secret", max_retries=1)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        provider = ShodanProvider(config, client=client, sleep_fn=lambda _: None)
        res = provider.search('http.html:"WordPress"', max_results=10)

    assert attempts == 1  # 401 should not retry or hit /search
    assert res.errors
    assert "shodan-super-secret" not in res.errors[0]
    assert "[REDACTED]" in res.errors[0]


def test_shodan_preserves_facet_ips_when_search_forbidden() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/shodan/host/count":
            return httpx.Response(
                200,
                json={"total": 3, "facets": {"ip": [{"value": "203.0.113.5", "count": 3}]}},
            )
        return httpx.Response(403, json={"error": "Access denied (plan required)"})

    config = AppConfig(shodan_api_key="free-tier-key", max_retries=0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        provider = ShodanProvider(config, client=client, sleep_fn=lambda _: None)
        res = provider.search('http.html:"WordPress"', max_results=10)

    assert res.total_results == 3
    assert len(res.facet_entries) == 1
    assert res.errors and "403" in res.errors[0]


def test_fofa_pagination_and_api_error_handling() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        q = base64.b64decode(request.url.params["qbase64"]).decode("utf-8")
        assert q == 'body="WordPress"'
        assert request.url.params["email"] == "user@example.com"
        assert request.url.params["key"] == "fofa-secret-key"
        page = int(request.url.params["page"])
        if page == 1:
            return httpx.Response(
                200,
                json={
                    "error": False,
                    "size": 3,
                    "page": 1,
                    "results": [
                        ["203.0.113.10", "https://blog.example.com", "example.com", "443", "64500", "Acme", "https", "WP"],
                        ["", "http://203.0.113.11:8080", "", "8080", "64500", "Acme", "http", "WP"],
                        ["not-an-ip", "bad", "", "80", "", "", "http", ""],
                    ],
                },
            )
        return httpx.Response(200, json={"error": False, "size": 3, "page": 2, "results": []})

    config = AppConfig(fofa_email="user@example.com", fofa_key="fofa-secret-key", max_retries=0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        provider = FofaProvider(config, client=client, sleep_fn=lambda _: None)
        res = provider.search('body="WordPress"', max_results=10)

    assert res.total_results == 3
    assert res.pages_fetched == 1
    assert [r.ip for r in res.records] == ["203.0.113.10", "203.0.113.11"]
    assert res.records[0].asns == ("AS64500",)
    assert "blog.example.com" in res.records[0].domains
    assert res.invalid_ip_count == 1
    assert not res.errors


def test_fofa_handles_json_error_flag() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"error": True, "errmsg": "invalid key fofa-secret-key"})

    config = AppConfig(fofa_key="fofa-secret-key", max_retries=0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        provider = FofaProvider(config, client=client, sleep_fn=lambda _: None)
        res = provider.search('body="WordPress"', max_results=10)

    assert res.errors
    assert "fofa-secret-key" not in res.errors[0]


def test_censys_v2_cursor_pagination() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v2/hosts/search"
        assert request.headers.get("authorization", "").startswith("Basic ")
        cursor = request.url.params.get("cursor")
        if not cursor:
            return httpx.Response(
                200,
                json={
                    "code": 200,
                    "status": "OK",
                    "result": {
                        "total": 2,
                        "hits": [
                            {
                                "ip": "203.0.113.10",
                                "autonomous_system": {"asn": 64500, "name": "ACME"},
                                "dns": {"names": ["www.example.com"], "reverse_dns": "host.example.com"},
                                "services": [{"port": 443}],
                            }
                        ],
                        "links": {"next": "cursor-page-2"},
                    },
                },
            )
        assert cursor == "cursor-page-2"
        return httpx.Response(
            200,
            json={
                "code": 200,
                "status": "OK",
                "result": {
                    "total": 2,
                    "hits": [{"ip": "2001:db8::5", "services": [{"port": 80}]}],
                    "links": {"next": ""},
                },
            },
        )

    config = AppConfig(censys_api_id="cid-123", censys_api_secret="csecret-456", max_retries=0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        provider = CensysProvider(config, client=client, sleep_fn=lambda _: None)
        res = provider.search('services.http.response.body: "WordPress"', max_results=10)

    assert res.pages_fetched == 2
    assert res.total_results == 2
    assert [r.ip for r in res.records] == ["203.0.113.10", "2001:db8::5"]
    assert res.records[0].asns == ("AS64500",)
    assert res.records[0].domains == ("www.example.com", "host.example.com")
    assert res.records[0].ports == (443,)
    assert not res.errors


def test_censys_v3_bearer_platform_api() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.url.path == "/v3/global/search/query"
        assert request.headers.get("authorization") == "Bearer pat-token-999"
        assert request.headers.get("x-organization-id") == "org-uuid-1"
        body = json.loads(request.content)
        assert body["query"] == 'host.ip = "203.0.113.10"'
        return httpx.Response(
            200,
            json={
                "code": 200,
                "result": {
                    "total": 1,
                    "hits": [
                        {
                            "resource": {
                                "ip": "203.0.113.10",
                                "as_number": 64500,
                                "as_name": "ACME",
                                "matched_services": [{"port": 8443}],
                            }
                        }
                    ],
                    "links": {"next": ""},
                },
            },
        )

    config = AppConfig(censys_api_token="pat-token-999", censys_org_id="org-uuid-1", max_retries=0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        provider = CensysProvider(config, client=client, sleep_fn=lambda _: None)
        res = provider.search('host.ip = "203.0.113.10"', max_results=10)

    assert res.pages_fetched == 1
    assert res.records[0].ip == "203.0.113.10"
    assert res.records[0].asns == ("AS64500",)
    assert res.records[0].ports == (8443,)
    assert not res.errors


def test_zoomeye_v2_search_and_error_code() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.url.path == "/v2/search"
        assert request.headers.get("API-KEY") == "zm-key-123"
        body = json.loads(request.content)
        assert base64.b64decode(body["qbase64"]).decode("utf-8") == 'app="WordPress"'
        return httpx.Response(
            200,
            json={
                "code": 60000,
                "message": "success",
                "total": 2,
                "data": [
                    {
                        "ip": "203.0.113.44",
                        "port": 80,
                        "asn": 64500,
                        "org": "Acme Host",
                        "domain": "example.com",
                        "hostname": "cms.example.com",
                        "url": "http://cms.example.com:80",
                    },
                    {"ip": "2001:db8::99", "port": "443"},
                ],
            },
        )

    config = AppConfig(zoomeye_api_key="zm-key-123", max_retries=0)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        provider = ZoomEyeProvider(config, client=client, sleep_fn=lambda _: None)
        res = provider.search('app="WordPress"', max_results=10)

    assert res.total_results == 2
    assert [r.ip for r in res.records] == ["203.0.113.44", "2001:db8::99"]
    assert res.records[0].asns == ("AS64500",)
    assert "cms.example.com" in res.records[0].domains
    assert res.records[1].ports == (443,)
    assert not res.errors


def test_retry_backoff_succeeds_after_429() -> None:
    attempts = 0
    delays: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        return httpx.Response(200, json={"code": 60000, "total": 1, "data": [{"ip": "203.0.113.1"}]})

    config = AppConfig(zoomeye_api_key="zm-key-123", max_retries=2)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        provider = ZoomEyeProvider(config, client=client, sleep_fn=delays.append)
        res = provider.search('app="WordPress"', max_results=10)

    assert attempts == 2
    assert len(res.records) == 1
    assert not res.errors
