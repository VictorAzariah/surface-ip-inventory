"""SSLMate Cert Spotter v1 CT API adapter (free unauthenticated tier for domains)."""

from __future__ import annotations

import threading
from typing import Any

import httpx

from surface_ip_inventory.config import AppConfig
from surface_ip_inventory.core.models import AssetRecord, ProviderResult
from surface_ip_inventory.core.scope_filter import normalize_domain
from surface_ip_inventory.providers.base import BaseProvider
from surface_ip_inventory.providers.dns_helper import ResolverFn, default_dns_resolver

CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
CERTSPOTTER_MAX_HOSTNAMES = 200


class CertSpotterProvider(BaseProvider):
    """Discovers subdomains via Cert Spotter CT logs and resolves their IPs via DNS."""

    name = "certspotter"
    display_name = "Cert Spotter (Free)"
    docs_url = "https://sslmate.com/ct_search_api/"
    required_env_vars = ()
    supports_facet_counts = False
    is_free_no_key = True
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
        return []

    def is_configured(self) -> bool:
        return True

    def auth_mode_label(self) -> str:
        return "free (no API key required; CT logs + DNS)"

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
        domain = normalize_domain(query)
        if not domain:
            result.errors.append("Cert Spotter requires a domain name (e.g. example.com).")
            return result

        if not self._resolve_dns:
            result.warnings.append(
                "DNS resolution disabled (--no-resolve-dns); skipping Cert Spotter IP lookup."
            )
            return result

        limit = max(1, max_results)
        host_cap = min(max(limit, 50), CERTSPOTTER_MAX_HOSTNAMES)
        client, should_close = self._build_client()
        try:
            try:
                response = client.get(
                    CERTSPOTTER_URL,
                    params={
                        "domain": domain,
                        "include_subdomains": "true",
                        "expand": "dns_names",
                    },
                )
            except KeyboardInterrupt:
                result.interrupted = True
                return result
            except httpx.TimeoutException:
                result.errors.append(
                    f"Cert Spotter timed out after {self.config.request_timeout}s."
                )
                return result
            except httpx.TransportError as exc:
                result.errors.append(self._safe(f"Network error: {exc}"))
                return result

            result.pages_fetched = 1
            if response.status_code == 429:
                result.errors.append("Cert Spotter rate limit reached (HTTP 429).")
                return result
            if response.status_code >= 400:
                result.errors.append(f"HTTP {response.status_code} from Cert Spotter.")
                return result

            try:
                payload: Any = response.json()
            except ValueError:
                result.errors.append("Malformed JSON response from Cert Spotter.")
                return result

            if not isinstance(payload, list):
                result.warnings.append("Unexpected Cert Spotter response format (expected list).")
                return result

            hostnames: list[str] = []
            seen_hosts: set[str] = set()
            for entry in payload:
                if not isinstance(entry, dict):
                    result.malformed_record_count += 1
                    continue
                dns_names = entry.get("dns_names")
                if not isinstance(dns_names, list):
                    continue
                for raw_name in dns_names:
                    normalized = normalize_domain(raw_name)
                    if not normalized:
                        continue
                    if normalized == domain or normalized.endswith(f".{domain}"):
                        if normalized not in seen_hosts:
                            seen_hosts.add(normalized)
                            hostnames.append(normalized)
                            if len(hostnames) >= host_cap:
                                result.truncated = True
                                break
                if len(hostnames) >= host_cap:
                    break

            result.total_results = len(hostnames)
            for host in hostnames:
                if stop_event and stop_event.is_set():
                    result.interrupted = True
                    break
                if len(result.records) >= limit:
                    result.truncated = True
                    break
                for ip_str in self._resolver_fn(host):
                    if len(result.records) >= limit:
                        result.truncated = True
                        break
                    result.records.append(
                        AssetRecord(ip=ip_str, provider=self.name, domains=(host,))
                    )
        finally:
            if should_close:
                client.close()

        return result
