"""User-configured SearXNG JSON API adapter for legal search-engine dorking (no scraping)."""

from __future__ import annotations

import threading
from typing import Any
from urllib.parse import urlsplit

import httpx

from surface_ip_inventory.config import AppConfig
from surface_ip_inventory.core.ip_validator import extract_hostname, extract_ip_from_host
from surface_ip_inventory.core.models import AssetRecord, ProviderResult
from surface_ip_inventory.core.scope_filter import normalize_domain
from surface_ip_inventory.providers.base import BaseProvider, ProviderAPIError
from surface_ip_inventory.providers.dns_helper import ResolverFn, default_dns_resolver


class SearxngProvider(BaseProvider):
    """Queries a user-supplied SearXNG JSON API endpoint and resolves discovered hosts."""

    name = "searxng"
    display_name = "SearXNG Dork API (Custom)"
    docs_url = "https://docs.searxng.org/dev/search_api.html"
    required_env_vars = ("SEARXNG_URL",)
    supports_facet_counts = False
    page_delay_seconds = 1.0

    def __init__(
        self,
        config: AppConfig,
        *,
        client: httpx.Client | None = None,
        sleep_fn=None,
        resolver_fn: ResolverFn = default_dns_resolver,
        resolve_dns: bool = True,
    ) -> None:
        if sleep_fn is None:
            super().__init__(config, client=client)
        else:
            super().__init__(config, client=client, sleep_fn=sleep_fn)
        self._resolver_fn = resolver_fn
        self._resolve_dns = resolve_dns

    def missing_credentials(self) -> list[str]:
        return [] if self.config.searxng_url else ["SEARXNG_URL"]

    def auth_mode_label(self) -> str:
        return "custom instance (no API key)" if self.is_configured() else "set SEARXNG_URL"

    def search(
        self,
        query: str,
        max_results: int,
        *,
        stop_event: threading.Event | None = None,
    ) -> ProviderResult:
        result = ProviderResult(
            provider=self.name,
            display_name=self.display_name,
            query=query,
        )
        base_url = (self.config.searxng_url or "").strip().rstrip("/")
        if not base_url:
            result.errors.append("Missing SEARXNG_URL (or --searxng-url) for SearXNG search.")
            return result

        parsed = urlsplit(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            result.errors.append(f"Invalid SEARXNG_URL {base_url!r}: must start with http:// or https://.")
            return result

        search_url = f"{base_url}/search"
        limit = max(1, max_results)
        max_pages = min(5, max(1, (limit + 9) // 10))
        client, should_close = self._build_client()
        try:
            seen_hosts: set[str] = set()
            for page in range(1, max_pages + 1):
                if stop_event and stop_event.is_set():
                    result.interrupted = True
                    break
                if page > 1 and not self._wait(self.page_delay_seconds, stop_event):
                    result.interrupted = True
                    break
                if len(result.records) >= limit:
                    result.truncated = True
                    break

                try:
                    data = self._request_json(
                        client,
                        "GET",
                        search_url,
                        params={"q": query, "format": "json", "pageno": page},
                        stop_event=stop_event,
                    )
                except KeyboardInterrupt:
                    result.interrupted = True
                    break
                except ProviderAPIError as exc:
                    result.errors.append(str(exc))
                    break

                result.pages_fetched += 1
                rows: Any = data.get("results")
                if not isinstance(rows, list) or not rows:
                    break

                for row in rows:
                    if len(result.records) >= limit:
                        result.truncated = True
                        break
                    if not isinstance(row, dict):
                        result.malformed_record_count += 1
                        continue
                    url = row.get("url")
                    if not isinstance(url, str) or not url.strip():
                        result.malformed_record_count += 1
                        continue

                    literal_ip = extract_ip_from_host(url)
                    if literal_ip:
                        result.records.append(AssetRecord(ip=literal_ip, provider=self.name))
                        continue

                    host = normalize_domain(extract_hostname(url))
                    if not host or host in seen_hosts:
                        continue
                    seen_hosts.add(host)

                    if not self._resolve_dns:
                        continue
                    for ip_str in self._resolver_fn(host):
                        if len(result.records) >= limit:
                            result.truncated = True
                            break
                        result.records.append(
                            AssetRecord(ip=ip_str, provider=self.name, domains=(host,))
                        )

            result.total_results = len(result.records)
        finally:
            if should_close:
                client.close()

        return result
