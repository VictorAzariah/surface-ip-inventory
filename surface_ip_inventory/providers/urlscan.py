"""URLScan.io official public Search API adapter (free, no API key required)."""

from __future__ import annotations

import re
import threading
from typing import Any

from surface_ip_inventory.core.ip_validator import validate_ip
from surface_ip_inventory.core.models import AssetRecord, ProviderResult
from surface_ip_inventory.core.scope_filter import normalize_asn, normalize_domain
from surface_ip_inventory.providers.base import BaseProvider, ProviderAPIError

URLSCAN_SEARCH_URL = "https://urlscan.io/api/v1/search/"
URLSCAN_ANON_MAX_RESULTS = 100
URLSCAN_AUTH_MAX_RESULTS = 1000
URLSCAN_PAGE_SIZE = 100

# Translate common Shodan/FOFA filter syntax when auto-falling back to free URLScan search.
_KV_RE = re.compile(
    r'^\s*(?:http\.html|http\.title|http\.component|body|title|header|server|product|ssl|domain|hostname|host|org|asn|ip|net|cidr)\s*[:=]+\s*"?([^"]+)"?\s*$',
    re.IGNORECASE,
)


def translate_query_for_urlscan(raw_query: str) -> tuple[str, str | None]:
    """Convert Shodan/FOFA-style single expressions to valid URLScan query syntax.

    Returns (urlscan_query, extracted_domain_if_any).
    """
    q = raw_query.strip()
    if not q:
        return q, None

    # Bare domain (e.g. example.com)
    domain_only = normalize_domain(q)
    if domain_only:
        return f"page.domain:{domain_only}", domain_only

    # Bare IP literal
    ip_only = validate_ip(q)
    if ip_only:
        return f"page.ip:{ip_only}", None

    # Bare ASN (e.g. AS64500)
    asn_only = normalize_asn(q)
    if asn_only and re.fullmatch(r"(?i)(?:AS)?\d+", q):
        return f"page.asn:{asn_only}", None

    match = _KV_RE.match(q)
    if match:
        key = q.split(":", 1)[0].split("=", 1)[0].strip().lower()
        value = match.group(1).strip()
        if key in ("domain", "hostname", "host"):
            dom = normalize_domain(value)
            if dom:
                return f"page.domain:{dom}", dom
        if key == "asn":
            asn_val = normalize_asn(value)
            if asn_val:
                return f"page.asn:{asn_val}", None
        if key == "ip":
            ip_val = validate_ip(value)
            if ip_val:
                return f"page.ip:{ip_val}", None
        if key in ("server", "product"):
            return f'page.server:"{value}"', None
        if key in ("http.title", "title"):
            return f'page.title:"{value}"', None
        if key in ("org",):
            return f'page.asnname:"{value}"', None
        # General content keywords (http.html, body, header, ssl, etc.)
        return f'"{value}"', None

    return q, None


class UrlscanProvider(BaseProvider):
    """Collects IPs from URLScan.io's free public search API (no API key required)."""

    name = "urlscan"
    display_name = "URLScan.io (Free)"
    docs_url = "https://urlscan.io/docs/api/"
    required_env_vars = ()
    optional_env_vars = ("URLSCAN_API_KEY",)
    supports_facet_counts = False
    is_free_no_key = True
    page_delay_seconds = 1.0

    def missing_credentials(self) -> list[str]:
        return []

    def is_configured(self) -> bool:
        return True

    def auth_mode_label(self) -> str:
        if self.config.urlscan_api_key:
            return "free tier + optional API key"
        return "free (no API key required)"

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

        has_key = bool(self.config.urlscan_api_key)
        cap = URLSCAN_AUTH_MAX_RESULTS if has_key else URLSCAN_ANON_MAX_RESULTS
        limit = min(max(1, max_results), cap)
        if max_results > cap:
            result.truncated = True
            if has_key:
                result.warnings.append(
                    f"URLScan authenticated free search caps results at {cap}; requested {max_results}."
                )

        headers: dict[str, str] = {"Accept": "application/json"}
        if self.config.urlscan_api_key:
            headers["API-Key"] = self.config.urlscan_api_key

        client, should_close = self._build_client()
        try:
            search_after: str | None = None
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
                    "size": min(max(1, remaining), URLSCAN_PAGE_SIZE),
                }
                if search_after:
                    params["search_after"] = search_after

                try:
                    data = self._request_json(
                        client,
                        "GET",
                        URLSCAN_SEARCH_URL,
                        params=params,
                        headers=headers,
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

                rows = data.get("results")
                if not isinstance(rows, list):
                    result.warnings.append("URLScan response missing 'results' list.")
                    break
                if not rows:
                    break

                for row in rows:
                    if len(result.records) >= limit:
                        result.truncated = True
                        break
                    self._parse_row(row, result)

                if len(rows) < params["size"]:
                    break

                last_row = rows[-1]
                sort_vals = last_row.get("sort") if isinstance(last_row, dict) else None
                if not isinstance(sort_vals, list) or not sort_vals:
                    break
                cursor = ",".join(str(item) for item in sort_vals)
                if cursor in seen_cursors:
                    break
                seen_cursors.add(cursor)
                search_after = cursor

            if not has_key and (len(result.records) >= cap or max_results > cap):
                result.truncated = True
                result.warnings.append(
                    "Hit URLScan.io's anonymous limit of 100 scan rows per query (many scans share IPs). "
                    "For more unique IPs without scraping: pass a FREE --urlscan-key (1,000/query), "
                    "or a free Shodan/FOFA/Censys API key, or refine your query (e.g. technologies:\"PHP\" "
                    "or page.server:\"PHP\")."
                )
        finally:
            if should_close:
                client.close()

        return result

    def _parse_row(self, row: Any, result: ProviderResult) -> None:
        if not isinstance(row, dict):
            result.malformed_record_count += 1
            return

        page = row.get("page")
        task = row.get("task")
        if not isinstance(page, dict):
            result.malformed_record_count += 1
            return

        raw_ip = page.get("ip")
        ip_str = validate_ip(raw_ip)
        if ip_str is None:
            if raw_ip not in (None, ""):
                result.invalid_ip_count += 1
            else:
                result.malformed_record_count += 1
            return

        asns: list[str] = []
        asn_norm = normalize_asn(page.get("asn"))
        if asn_norm:
            asns.append(asn_norm)

        domains: list[str] = []
        task_domain = task.get("domain") if isinstance(task, dict) else None
        for candidate in (page.get("domain"), task_domain):
            domain_norm = normalize_domain(candidate)
            if domain_norm and domain_norm not in domains:
                domains.append(domain_norm)

        org = page.get("asnname")
        org_clean = org.strip() if isinstance(org, str) and org.strip() else None

        result.records.append(
            AssetRecord(
                ip=ip_str,
                provider=self.name,
                asns=tuple(asns),
                domains=tuple(domains),
                org=org_clean,
            )
        )
