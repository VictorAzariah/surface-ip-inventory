"""Shodan official REST API adapter (/shodan/host/count and /shodan/host/search)."""

from __future__ import annotations

import math
import threading
from typing import Any

from surface_ip_inventory.core.ip_validator import validate_ip
from surface_ip_inventory.core.models import AssetRecord, FacetEntry, ProviderResult
from surface_ip_inventory.core.scope_filter import normalize_asn, normalize_domain
from surface_ip_inventory.providers.base import BaseProvider, ProviderAPIError

SHODAN_COUNT_URL = "https://api.shodan.io/shodan/host/count"
SHODAN_SEARCH_URL = "https://api.shodan.io/shodan/host/search"
SHODAN_PAGE_SIZE = 100
SHODAN_MAX_FACET_COUNT = 1000


class ShodanProvider(BaseProvider):
    """Collects IPs and official IP facet counts from Shodan's REST API."""

    name = "shodan"
    display_name = "Shodan"
    docs_url = "https://developer.shodan.io/api"
    required_env_vars = ("SHODAN_API_KEY",)
    supports_facet_counts = True
    page_delay_seconds = 1.0

    def missing_credentials(self) -> list[str]:
        return [] if self.config.shodan_api_key else ["SHODAN_API_KEY"]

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
        if not self.config.shodan_api_key:
            result.errors.append("Missing SHODAN_API_KEY environment variable.")
            return result

        api_key = self.config.shodan_api_key
        limit = max(1, max_results)
        facet_limit = min(limit, SHODAN_MAX_FACET_COUNT)

        client, should_close = self._build_client()
        try:
            # 1) Query /shodan/host/count (free, no query credits) for total + ip facets.
            try:
                count_data = self._request_json(
                    client,
                    "GET",
                    SHODAN_COUNT_URL,
                    params={
                        "key": api_key,
                        "query": query,
                        "facets": f"ip:{facet_limit}",
                    },
                    stop_event=stop_event,
                )
                self._apply_count_response(count_data, result)
            except KeyboardInterrupt:
                result.interrupted = True
                return result
            except ProviderAPIError as exc:
                # Authentication failures will also fail /search; abort early.
                if exc.status_code in (401, 402):
                    result.errors.append(str(exc))
                    return result
                result.warnings.append(f"Shodan count/facet request failed: {exc}")

            # 2) Paginate /shodan/host/search for full match records (IPv4/IPv6 + ASN/domains).
            max_pages = max(1, math.ceil(limit / SHODAN_PAGE_SIZE)) + 5
            page = 1
            while len(result.records) < limit and page <= max_pages:
                if stop_event and stop_event.is_set():
                    result.interrupted = True
                    break

                if page > 1 and not self._wait(self.page_delay_seconds, stop_event):
                    result.interrupted = True
                    break

                try:
                    data = self._request_json(
                        client,
                        "GET",
                        SHODAN_SEARCH_URL,
                        params={
                            "key": api_key,
                            "query": query,
                            "page": page,
                        },
                        stop_event=stop_event,
                    )
                except KeyboardInterrupt:
                    result.interrupted = True
                    break
                except ProviderAPIError as exc:
                    result.errors.append(str(exc))
                    break

                result.pages_fetched += 1
                total = data.get("total")
                if isinstance(total, int) and not isinstance(total, bool) and total >= 0:
                    result.total_results = total

                if not result.facet_entries:
                    self._extract_facets(data.get("facets"), result)

                matches = data.get("matches")
                if not isinstance(matches, list):
                    result.warnings.append(f"Shodan page {page} missing 'matches' list.")
                    break
                if not matches:
                    break

                for item in matches:
                    if len(result.records) >= limit:
                        result.truncated = True
                        break
                    self._parse_match(item, result)

                if result.total_results is not None and page * SHODAN_PAGE_SIZE >= result.total_results:
                    break
                if len(matches) < SHODAN_PAGE_SIZE:
                    break
                if len(result.records) >= limit:
                    result.truncated = True
                    break
                page += 1
        finally:
            if should_close:
                client.close()

        return result

    def _apply_count_response(self, data: dict[str, Any], result: ProviderResult) -> None:
        total = data.get("total")
        if isinstance(total, int) and not isinstance(total, bool) and total >= 0:
            result.total_results = total
        self._extract_facets(data.get("facets"), result)

    def _extract_facets(self, facets: Any, result: ProviderResult) -> None:
        if not isinstance(facets, dict):
            return
        ip_facets = facets.get("ip")
        if not isinstance(ip_facets, list):
            return
        for entry in ip_facets:
            if not isinstance(entry, dict):
                result.malformed_record_count += 1
                continue
            ip_str = validate_ip(entry.get("value"))
            count = entry.get("count")
            if ip_str is None:
                result.invalid_ip_count += 1
                continue
            if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                result.malformed_record_count += 1
                continue
            result.facet_entries.append(FacetEntry(ip=ip_str, count=count))

    def _parse_match(self, item: Any, result: ProviderResult) -> None:
        if not isinstance(item, dict):
            result.malformed_record_count += 1
            return

        asns: list[str] = []
        raw_asn = normalize_asn(item.get("asn"))
        if raw_asn:
            asns.append(raw_asn)

        domains: list[str] = []
        for field_name in ("domains", "hostnames"):
            raw_list = item.get(field_name)
            if isinstance(raw_list, list):
                for value in raw_list:
                    normalized = normalize_domain(value)
                    if normalized and normalized not in domains:
                        domains.append(normalized)

        ports: list[int] = []
        raw_port = item.get("port")
        if isinstance(raw_port, int) and not isinstance(raw_port, bool) and 0 < raw_port <= 65535:
            ports.append(raw_port)

        org = item.get("org")
        org_clean = org.strip() if isinstance(org, str) and org.strip() else None

        candidates = [item.get("ip_str"), item.get("ipv6")]
        extracted_any = False
        had_non_empty = False
        for candidate in candidates:
            if candidate is None or candidate == "":
                continue
            had_non_empty = True
            valid_ip = validate_ip(candidate)
            if valid_ip is None:
                result.invalid_ip_count += 1
                continue
            extracted_any = True
            result.records.append(
                AssetRecord(
                    ip=valid_ip,
                    provider=self.name,
                    asns=tuple(asns),
                    domains=tuple(domains),
                    ports=tuple(ports),
                    org=org_clean,
                )
            )

        if not extracted_any and not had_non_empty:
            result.malformed_record_count += 1
