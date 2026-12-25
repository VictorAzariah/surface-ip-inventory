"""ZoomEye official API v2 adapter (POST /v2/search)."""

from __future__ import annotations

import base64
import math
import threading
from typing import Any

from surface_ip_inventory.core.ip_validator import extract_hostname, validate_ip
from surface_ip_inventory.core.models import AssetRecord, ProviderResult
from surface_ip_inventory.core.scope_filter import normalize_asn, normalize_domain
from surface_ip_inventory.providers.base import BaseProvider, ProviderAPIError

ZOOMEYE_SEARCH_URL = "https://api.zoomeye.ai/v2/search"
ZOOMEYE_FIELDS = "ip,port,asn,org,hostname,domain,url,update_time"
ZOOMEYE_SUCCESS_CODE = 60000
ZOOMEYE_PAGE_SIZE = 50


class ZoomEyeProvider(BaseProvider):
    """Collects IPs from ZoomEye's official v2 search API."""

    name = "zoomeye"
    display_name = "ZoomEye"
    docs_url = "https://www.zoomeye.ai/doc"
    required_env_vars = ("ZOOMEYE_API_KEY",)
    supports_facet_counts = False
    page_delay_seconds = 0.5

    def missing_credentials(self) -> list[str]:
        return [] if self.config.zoomeye_api_key else ["ZOOMEYE_API_KEY"]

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
        if not self.config.zoomeye_api_key:
            result.errors.append("Missing ZOOMEYE_API_KEY environment variable.")
            return result

        limit = max(1, max_results)
        page_size = min(max(1, limit), ZOOMEYE_PAGE_SIZE)
        qbase64 = base64.b64encode(query.encode("utf-8")).decode("ascii")
        headers = {
            "API-KEY": self.config.zoomeye_api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

        client, should_close = self._build_client()
        try:
            max_pages = max(1, math.ceil(limit / page_size)) + 5
            page = 1
            while len(result.records) < limit and page <= max_pages:
                if stop_event and stop_event.is_set():
                    result.interrupted = True
                    break

                if page > 1 and not self._wait(self.page_delay_seconds, stop_event):
                    result.interrupted = True
                    break

                body = {
                    "qbase64": qbase64,
                    "fields": ZOOMEYE_FIELDS,
                    "page": page,
                    "pagesize": page_size,
                }
                try:
                    data = self._request_json(
                        client,
                        "POST",
                        ZOOMEYE_SEARCH_URL,
                        headers=headers,
                        json_body=body,
                        stop_event=stop_event,
                    )
                except KeyboardInterrupt:
                    result.interrupted = True
                    break
                except ProviderAPIError as exc:
                    result.errors.append(str(exc))
                    break

                result.pages_fetched += 1

                code = data.get("code")
                if code is not None and code != ZOOMEYE_SUCCESS_CODE:
                    message = str(data.get("message") or f"ZoomEye error code {code}")
                    result.errors.append(self._safe(f"ZoomEye API error ({code}): {message}"))
                    break

                total = data.get("total")
                if isinstance(total, int) and not isinstance(total, bool) and total >= 0:
                    result.total_results = total

                rows = data.get("data")
                if not isinstance(rows, list):
                    result.warnings.append(f"ZoomEye page {page} missing 'data' list.")
                    break
                if not rows:
                    break

                for row in rows:
                    if len(result.records) >= limit:
                        result.truncated = True
                        break
                    self._parse_row(row, result)

                if result.total_results is not None and page * page_size >= result.total_results:
                    break
                if len(rows) < page_size:
                    break
                if len(result.records) >= limit:
                    result.truncated = True
                    break
                page += 1
        finally:
            if should_close:
                client.close()

        return result

    def _parse_row(self, row: Any, result: ProviderResult) -> None:
        if not isinstance(row, dict):
            result.malformed_record_count += 1
            return

        raw_ip = row.get("ip")
        ip_str = validate_ip(raw_ip)
        if ip_str is None:
            if raw_ip not in (None, ""):
                result.invalid_ip_count += 1
            else:
                result.malformed_record_count += 1
            return

        asns: list[str] = []
        asn_norm = normalize_asn(row.get("asn"))
        if asn_norm:
            asns.append(asn_norm)

        domains: list[str] = []
        for candidate in (row.get("domain"), row.get("hostname"), extract_hostname(row.get("url"))):
            domain_norm = normalize_domain(candidate)
            if domain_norm and domain_norm not in domains:
                domains.append(domain_norm)

        ports: list[int] = []
        raw_port = row.get("port")
        if isinstance(raw_port, int) and not isinstance(raw_port, bool) and 0 < raw_port <= 65535:
            ports.append(raw_port)
        elif isinstance(raw_port, str) and raw_port.strip().isdigit():
            parsed = int(raw_port.strip())
            if 0 < parsed <= 65535:
                ports.append(parsed)

        raw_org = row.get("org")
        org_clean = raw_org.strip() if isinstance(raw_org, str) and raw_org.strip() else None

        result.records.append(
            AssetRecord(
                ip=ip_str,
                provider=self.name,
                asns=tuple(asns),
                domains=tuple(domains),
                ports=tuple(ports),
                org=org_clean,
            )
        )
