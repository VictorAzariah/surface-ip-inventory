"""Censys official API adapter (Platform API v3 and legacy Search v2)."""

from __future__ import annotations

import threading
from typing import Any

from surface_ip_inventory.core.ip_validator import validate_ip
from surface_ip_inventory.core.models import AssetRecord, ProviderResult
from surface_ip_inventory.core.scope_filter import normalize_asn, normalize_domain
from surface_ip_inventory.providers.base import BaseProvider, ProviderAPIError

CENSYS_V2_SEARCH_URL = "https://search.censys.io/api/v2/hosts/search"
CENSYS_V3_SEARCH_URL = "https://api.platform.censys.io/v3/global/search/query"
CENSYS_MAX_PAGE_SIZE = 100


class CensysProvider(BaseProvider):
    """Collects IPs from Censys using Platform API v3 (PAT) or legacy Search v2 (ID/Secret)."""

    name = "censys"
    display_name = "Censys"
    docs_url = "https://docs.censys.com/reference/get-started#/"
    required_env_vars = ("CENSYS_API_ID", "CENSYS_API_SECRET")
    optional_env_vars = ("CENSYS_API_TOKEN", "CENSYS_ORG_ID")
    supports_facet_counts = False
    page_delay_seconds = 0.5

    def _use_v3(self) -> bool:
        return bool(self.config.censys_api_token)

    def _use_v2(self) -> bool:
        return bool(self.config.censys_api_id and self.config.censys_api_secret)

    def missing_credentials(self) -> list[str]:
        if self._use_v3() or self._use_v2():
            return []
        missing: list[str] = []
        if not self.config.censys_api_id:
            missing.append("CENSYS_API_ID")
        if not self.config.censys_api_secret:
            missing.append("CENSYS_API_SECRET")
        return missing

    def auth_mode_label(self) -> str:
        if self._use_v3():
            return "v3 Platform API (Bearer token)"
        if self._use_v2():
            return "v2 Search API (API ID/Secret)"
        return "missing credentials"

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
        if not self.is_configured():
            result.errors.append(
                "Missing Censys credentials (set CENSYS_API_ID and CENSYS_API_SECRET, "
                "or CENSYS_API_TOKEN for Platform API v3)."
            )
            return result

        limit = max(1, max_results)
        client, should_close = self._build_client()
        try:
            if self._use_v3():
                self._search_v3(client, query, limit, result, stop_event)
            else:
                result.warnings.append(
                    "Using Censys Search v2 (legacy); consider migrating to Platform API v3 "
                    "with CENSYS_API_TOKEN."
                )
                self._search_v2(client, query, limit, result, stop_event)
        finally:
            if should_close:
                client.close()

        return result

    def _search_v2(
        self,
        client,
        query: str,
        limit: int,
        result: ProviderResult,
        stop_event: threading.Event | None,
    ) -> None:
        auth = (self.config.censys_api_id or "", self.config.censys_api_secret or "")
        cursor: str | None = None
        seen_cursors: set[str] = set()

        while len(result.records) < limit:
            if stop_event and stop_event.is_set():
                result.interrupted = True
                break

            if result.pages_fetched > 0 and not self._wait(self.page_delay_seconds, stop_event):
                result.interrupted = True
                break

            remaining = limit - len(result.records)
            params: dict[str, Any] = {
                "q": query,
                "per_page": min(max(1, remaining), CENSYS_MAX_PAGE_SIZE),
            }
            if cursor:
                params["cursor"] = cursor

            try:
                data = self._request_json(
                    client,
                    "GET",
                    CENSYS_V2_SEARCH_URL,
                    params=params,
                    auth=auth,
                    stop_event=stop_event,
                )
            except KeyboardInterrupt:
                result.interrupted = True
                break
            except ProviderAPIError as exc:
                result.errors.append(str(exc))
                break

            result.pages_fetched += 1
            body = data.get("result")
            if not isinstance(body, dict):
                result.warnings.append("Censys v2 response missing 'result' object.")
                break

            total = body.get("total")
            if isinstance(total, int) and not isinstance(total, bool) and total >= 0:
                result.total_results = total

            hits = body.get("hits")
            if not isinstance(hits, list):
                result.warnings.append("Censys v2 response missing 'hits' list.")
                break
            if not hits:
                break

            for hit in hits:
                if len(result.records) >= limit:
                    result.truncated = True
                    break
                self._parse_hit(hit, result)

            links = body.get("links")
            next_cursor = links.get("next") if isinstance(links, dict) else None
            if not isinstance(next_cursor, str) or not next_cursor.strip():
                break
            if next_cursor in seen_cursors:
                break
            seen_cursors.add(next_cursor)
            cursor = next_cursor

            if len(result.records) >= limit:
                result.truncated = True
                break

    def _search_v3(
        self,
        client,
        query: str,
        limit: int,
        result: ProviderResult,
        stop_event: threading.Event | None,
    ) -> None:
        headers: dict[str, str] = {
            "Authorization": f"Bearer {self.config.censys_api_token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self.config.censys_org_id:
            headers["X-Organization-ID"] = self.config.censys_org_id

        page_token: str | None = None
        seen_tokens: set[str] = set()

        while len(result.records) < limit:
            if stop_event and stop_event.is_set():
                result.interrupted = True
                break

            if result.pages_fetched > 0 and not self._wait(self.page_delay_seconds, stop_event):
                result.interrupted = True
                break

            remaining = limit - len(result.records)
            payload: dict[str, Any] = {
                "query": query,
                "page_size": min(max(1, remaining), CENSYS_MAX_PAGE_SIZE),
            }
            if page_token:
                payload["page_token"] = page_token

            try:
                data = self._request_json(
                    client,
                    "POST",
                    CENSYS_V3_SEARCH_URL,
                    headers=headers,
                    json_body=payload,
                    stop_event=stop_event,
                )
            except KeyboardInterrupt:
                result.interrupted = True
                break
            except ProviderAPIError as exc:
                result.errors.append(str(exc))
                break

            result.pages_fetched += 1
            body = data.get("result")
            if not isinstance(body, dict):
                result.warnings.append("Censys v3 response missing 'result' object.")
                break

            total = body.get("total")
            if isinstance(total, int) and not isinstance(total, bool) and total >= 0:
                result.total_results = total

            hits = body.get("hits")
            if not isinstance(hits, list):
                result.warnings.append("Censys v3 response missing 'hits' list.")
                break
            if not hits:
                break

            for hit in hits:
                if len(result.records) >= limit:
                    result.truncated = True
                    break
                self._parse_hit(hit, result)

            links = body.get("links")
            next_token = links.get("next") if isinstance(links, dict) else None
            if not isinstance(next_token, str) or not next_token.strip():
                next_token = body.get("next_page_token")
            if not isinstance(next_token, str) or not next_token.strip():
                break
            if next_token in seen_tokens:
                break
            seen_tokens.add(next_token)
            page_token = next_token

            if len(result.records) >= limit:
                result.truncated = True
                break

    def _parse_hit(self, hit: Any, result: ProviderResult) -> None:
        if not isinstance(hit, dict):
            result.malformed_record_count += 1
            return

        # Support both flat hits and v3 resource-wrapped hits.
        resource = hit.get("resource") if isinstance(hit.get("resource"), dict) else hit
        if not isinstance(resource, dict):
            result.malformed_record_count += 1
            return

        raw_ip = resource.get("ip")
        ip_str = validate_ip(raw_ip)
        if ip_str is None:
            if raw_ip not in (None, ""):
                result.invalid_ip_count += 1
            else:
                result.malformed_record_count += 1
            return

        asns: list[str] = []
        org: str | None = None
        as_block = resource.get("autonomous_system")
        if isinstance(as_block, dict):
            asn_norm = normalize_asn(as_block.get("asn"))
            if asn_norm:
                asns.append(asn_norm)
            name = as_block.get("name") or as_block.get("description")
            if isinstance(name, str) and name.strip():
                org = name.strip()
        else:
            asn_norm = normalize_asn(resource.get("as_number"))
            if asn_norm:
                asns.append(asn_norm)
            as_name = resource.get("as_name")
            if isinstance(as_name, str) and as_name.strip():
                org = as_name.strip()

        domains: list[str] = []
        raw_name = normalize_domain(resource.get("name"))
        if raw_name:
            domains.append(raw_name)

        dns = resource.get("dns")
        if isinstance(dns, dict):
            names = dns.get("names")
            if isinstance(names, list):
                for entry in names:
                    normalized = normalize_domain(entry)
                    if normalized and normalized not in domains:
                        domains.append(normalized)
            rev = dns.get("reverse_dns")
            if isinstance(rev, str):
                normalized = normalize_domain(rev)
                if normalized and normalized not in domains:
                    domains.append(normalized)
            elif isinstance(rev, dict) and isinstance(rev.get("names"), list):
                for entry in rev["names"]:
                    normalized = normalize_domain(entry)
                    if normalized and normalized not in domains:
                        domains.append(normalized)

        ports: list[int] = []
        for service_key in ("matched_services", "services"):
            services = resource.get(service_key)
            if isinstance(services, list):
                for svc in services:
                    if isinstance(svc, dict):
                        port = svc.get("port")
                        if (
                            isinstance(port, int)
                            and not isinstance(port, bool)
                            and 0 < port <= 65535
                            and port not in ports
                        ):
                            ports.append(port)

        result.records.append(
            AssetRecord(
                ip=ip_str,
                provider=self.name,
                asns=tuple(asns),
                domains=tuple(domains),
                ports=tuple(ports),
                org=org,
            )
        )
