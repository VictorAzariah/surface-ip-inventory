"""FOFA official Search API adapter (/api/v1/search/all)."""

from __future__ import annotations

import base64
import math
import threading
from typing import Any

from surface_ip_inventory.core.ip_validator import extract_hostname, extract_ip_from_host, validate_ip
from surface_ip_inventory.core.models import AssetRecord, ProviderResult
from surface_ip_inventory.core.scope_filter import normalize_asn, normalize_domain
from surface_ip_inventory.providers.base import BaseProvider, ProviderAPIError

FOFA_SEARCH_URL = "https://fofa.info/api/v1/search/all"
FOFA_FIELDS = ("ip", "host", "domain", "port", "asn", "org", "protocol", "title")
FOFA_MAX_PAGE_SIZE = 10000
FOFA_DEFAULT_PAGE_SIZE = 100


class FofaProvider(BaseProvider):
    """Collects IPs from FOFA's official REST API v1."""

    name = "fofa"
    display_name = "FOFA"
    docs_url = "https://en.fofa.info/api"
    required_env_vars = ("FOFA_KEY",)
    optional_env_vars = ("FOFA_EMAIL",)
    supports_facet_counts = False
    page_delay_seconds = 0.5

    def missing_credentials(self) -> list[str]:
        return [] if self.config.fofa_key else ["FOFA_KEY"]

    def auth_mode_label(self) -> str:
        if not self.config.fofa_key:
            return "missing credentials"
        if self.config.fofa_email:
            return "key + email"
        return "key only (email optional)"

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
        if not self.config.fofa_key:
            result.errors.append("Missing FOFA_KEY environment variable.")
            return result

        limit = max(1, max_results)
        qbase64 = base64.b64encode(query.encode("utf-8")).decode("ascii")
        fields_param = ",".join(FOFA_FIELDS)
        page_size = min(max(1, limit), FOFA_DEFAULT_PAGE_SIZE, FOFA_MAX_PAGE_SIZE)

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

                params: dict[str, Any] = {
                    "key": self.config.fofa_key,
                    "qbase64": qbase64,
                    "fields": fields_param,
                    "page": page,
                    "size": page_size,
                    "r_type": "json",
                }
                if self.config.fofa_email:
                    params["email"] = self.config.fofa_email

                try:
                    data = self._request_json(
                        client,
                        "GET",
                        FOFA_SEARCH_URL,
                        params=params,
                        stop_event=stop_event,
                    )
                except KeyboardInterrupt:
                    result.interrupted = True
                    break
                except ProviderAPIError as exc:
                    result.errors.append(str(exc))
                    break

                result.pages_fetched += 1

                if data.get("error") is True:
                    errmsg = str(data.get("errmsg") or "FOFA API returned error=true")
                    result.errors.append(self._safe(f"FOFA API error: {errmsg}"))
                    break

                total = data.get("size")
                if isinstance(total, int) and not isinstance(total, bool) and total >= 0:
                    result.total_results = total

                rows = data.get("results")
                if not isinstance(rows, list):
                    result.warnings.append(f"FOFA page {page} missing 'results' list.")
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
        if isinstance(row, dict):
            raw_ip = row.get("ip")
            raw_host = row.get("host")
            raw_domain = row.get("domain")
            raw_port = row.get("port")
            raw_asn = row.get("asn")
            raw_org = row.get("org")
        elif isinstance(row, list) and row:
            padded = row + [None] * max(0, len(FOFA_FIELDS) - len(row))
            raw_ip, raw_host, raw_domain, raw_port, raw_asn, raw_org = padded[:6]
        else:
            result.malformed_record_count += 1
            return

        ip_str = validate_ip(raw_ip)
        if ip_str is None and isinstance(raw_host, str):
            ip_str = extract_ip_from_host(raw_host)

        if ip_str is None:
            if raw_ip not in (None, ""):
                result.invalid_ip_count += 1
            else:
                result.malformed_record_count += 1
            return

        asns: list[str] = []
        asn_norm = normalize_asn(raw_asn)
        if asn_norm:
            asns.append(asn_norm)

        domains: list[str] = []
        for candidate in (raw_domain, extract_hostname(raw_host)):
            domain_norm = normalize_domain(candidate)
            if domain_norm and domain_norm not in domains:
                domains.append(domain_norm)

        ports: list[int] = []
        port_val = _parse_port(raw_port)
        if port_val is not None:
            ports.append(port_val)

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


def _parse_port(raw: Any) -> int | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        port = raw
    elif isinstance(raw, str) and raw.strip().isdigit():
        port = int(raw.strip())
    else:
        return None
    return port if 0 < port <= 65535 else None
