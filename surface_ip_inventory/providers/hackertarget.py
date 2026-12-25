"""HackerTarget free Host Search API adapter (no API key required; domain queries)."""

from __future__ import annotations

import threading

import httpx

from surface_ip_inventory.core.ip_validator import validate_ip
from surface_ip_inventory.core.models import AssetRecord, ProviderResult
from surface_ip_inventory.core.scope_filter import normalize_domain
from surface_ip_inventory.providers.base import BaseProvider

HACKERTARGET_HOSTSEARCH_URL = "https://api.hackertarget.com/hostsearch/"
HACKERTARGET_FREE_MAX_RESULTS = 50


class HackerTargetProvider(BaseProvider):
    """Collects subdomain IPs for a domain via HackerTarget's free API (no key required)."""

    name = "hackertarget"
    display_name = "HackerTarget (Free)"
    docs_url = "https://hackertarget.com/"
    required_env_vars = ()
    supports_facet_counts = False
    is_free_no_key = True
    page_delay_seconds = 1.0

    def missing_credentials(self) -> list[str]:
        return []

    def is_configured(self) -> bool:
        return True

    def auth_mode_label(self) -> str:
        return "free (no API key required; ~20 req/day)"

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
            result.errors.append(
                "HackerTarget hostsearch requires a domain name (e.g. example.com)."
            )
            return result

        if stop_event and stop_event.is_set():
            result.interrupted = True
            return result

        limit = min(max(1, max_results), HACKERTARGET_FREE_MAX_RESULTS)
        client, should_close = self._build_client()
        try:
            try:
                response = client.get(
                    HACKERTARGET_HOSTSEARCH_URL,
                    params={"q": domain},
                )
            except KeyboardInterrupt:
                result.interrupted = True
                return result
            except httpx.TimeoutException:
                result.errors.append(
                    f"Request timed out after {self.config.request_timeout}s."
                )
                return result
            except httpx.TransportError as exc:
                result.errors.append(self._safe(f"Network error: {exc}"))
                return result

            result.pages_fetched = 1
            if response.status_code >= 400:
                result.errors.append(f"HTTP {response.status_code}: {response.text.strip()[:200]}")
                return result

            text = response.text.strip()
            if not text:
                return result

            lower = text.lower()
            if (
                "api count exceeded" in lower
                or lower.startswith("error ")
                or "invalid domain" in lower
                or "no dns a records found" in lower
            ):
                if "no dns a records found" in lower:
                    result.total_results = 0
                    return result
                result.errors.append(self._safe(f"HackerTarget API message: {text[:240]}"))
                return result

            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                if "," not in line:
                    result.malformed_record_count += 1
                    continue
                raw_host, raw_ip = line.split(",", 1)
                ip_str = validate_ip(raw_ip)
                if ip_str is None:
                    result.invalid_ip_count += 1
                    continue
                if len(result.records) >= limit:
                    result.truncated = True
                    continue
                host_norm = normalize_domain(raw_host)
                domains = (host_norm,) if host_norm else ()
                result.records.append(
                    AssetRecord(
                        ip=ip_str,
                        provider=self.name,
                        domains=domains,
                    )
                )

            result.total_results = len(result.records)
        finally:
            if should_close:
                client.close()

        return result
