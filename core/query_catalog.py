"""Curated Shodan and FOFA query catalogs for authorized asset inventory."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class QueryEntry:
    """Single documented search filter, operator, or query example."""

    syntax: str
    description: str
    example: str


@dataclass(frozen=True)
class QueryCategory:
    """Named group of related query entries."""

    key: str
    title: str
    entries: tuple[QueryEntry, ...]


@dataclass(frozen=True)
class ProviderQueryCatalog:
    """Complete query reference catalog for one asset-search provider."""

    provider: str
    display_name: str
    docs_url: str
    notes: tuple[str, ...]
    categories: tuple[QueryCategory, ...]


SHODAN_CATALOG = ProviderQueryCatalog(
    provider="shodan",
    display_name="Shodan",
    docs_url="https://www.shodan.io/search/filters",
    notes=(
        "Shodan uses `filter:value` syntax; quote values containing spaces (e.g. http.title:\"Acme Portal\").",
        "Always pair broad technology queries with an authorized scope.json (and prefer scoping with net:, asn:, or hostname:).",
        "Use `python main.py collect --provider shodan --query '<query>' --scope scope.json`.",
    ),
    categories=(
        QueryCategory(
            key="network",
            title="Network, Scope & Infrastructure",
            entries=(
                QueryEntry("ip", "Match a specific IPv4 or IPv6 address.", 'ip:203.0.113.10'),
                QueryEntry("net", "Filter by CIDR network block (IPv4 or IPv6).", 'net:203.0.113.0/24'),
                QueryEntry("asn", "Filter by Autonomous System Number.", 'asn:AS64500'),
                QueryEntry("port", "Filter by open port number(s).", 'port:443'),
                QueryEntry("hostname", "Match full or partial DNS hostname.", 'hostname:example.com'),
                QueryEntry("domain", "Match registered domain name metadata.", 'domain:example.com'),
                QueryEntry("org", "Filter by organization assigned to the IP block.", 'org:"Example Corp"'),
                QueryEntry("isp", "Filter by ISP or hosting provider.", 'isp:"Example Cloud"'),
            ),
        ),
        QueryCategory(
            key="http",
            title="HTTP & Web Application",
            entries=(
                QueryEntry("http.html", "Search HTML response body text.", 'http.html:"WordPress"'),
                QueryEntry("http.title", "Search HTML <title> text.", 'http.title:"Example Portal"'),
                QueryEntry("http.status", "Filter by HTTP status code.", 'http.status:200'),
                QueryEntry("http.component", "Filter by detected web technology/framework.", 'http.component:"WordPress"'),
                QueryEntry("http.component_category", "Filter by web technology category.", 'http.component_category:"cms"'),
                QueryEntry("http.favicon.hash", "Match a MurmurHash3 favicon hash.", 'http.favicon.hash:-123456789'),
                QueryEntry("http.headers_hash", "Match identical HTTP response header sets.", 'http.headers_hash:123456789'),
                QueryEntry("http.waf", "Filter by detected Web Application Firewall.", 'http.waf:"Cloudflare"'),
            ),
        ),
        QueryCategory(
            key="tls",
            title="SSL / TLS & Certificates",
            entries=(
                QueryEntry("ssl", "Search SSL/TLS banner text across services.", 'ssl:"example.com"'),
                QueryEntry("ssl.version", "Filter by negotiated SSL/TLS version.", 'ssl.version:tlsv1.2'),
                QueryEntry("ssl.alpn", "Filter by ALPN protocol (e.g. h2).", 'ssl.alpn:h2'),
                QueryEntry("ssl.cert.subject.cn", "Match certificate Subject Common Name.", 'ssl.cert.subject.cn:"example.com"'),
                QueryEntry("ssl.cert.issuer.cn", "Match certificate Issuer Common Name.", 'ssl.cert.issuer.cn:"Let\'s Encrypt"'),
                QueryEntry("ssl.cert.expired", "Identify expired or valid certificates.", 'ssl.cert.expired:true'),
                QueryEntry("ssl.cert.fingerprint", "Match SHA-1 certificate fingerprint.", 'ssl.cert.fingerprint:<sha1>'),
                QueryEntry("ssl.jarm", "Match server JARM TLS fingerprint.", 'ssl.jarm:<jarm_hash>'),
                QueryEntry("ssl.ja3s", "Match server JA3S TLS fingerprint.", 'ssl.ja3s:<ja3s_hash>'),
            ),
        ),
        QueryCategory(
            key="services",
            title="Software, OS & Service Metadata",
            entries=(
                QueryEntry("product", "Filter by detected server/software name.", 'product:nginx'),
                QueryEntry("version", "Filter by software version string.", 'product:nginx version:1.24'),
                QueryEntry("os", "Filter by detected operating system.", 'os:Linux'),
                QueryEntry("device", "Filter by device classification.", 'device:router'),
                QueryEntry("cpe", "Filter by CPE identifier.", 'cpe:"cpe:/a:apache:http_server"'),
                QueryEntry("cpe23", "Filter by CPE 2.3 identifier.", 'cpe23:"cpe:2.3:a:f5:nginx"'),
                QueryEntry("tag", "Filter by Shodan asset tag.", 'tag:cloud'),
            ),
        ),
        QueryCategory(
            key="cms",
            title="Common Web Stack & CMS Inventory",
            entries=(
                QueryEntry("WordPress", "Inventory WordPress instances in scope.", 'http.html:"WordPress"'),
                QueryEntry("WordPress (component)", "Component-based WordPress detection.", 'http.component:"WordPress"'),
                QueryEntry("Drupal", "Inventory Drupal deployments in scope.", 'http.component:"Drupal"'),
                QueryEntry("Joomla", "Inventory Joomla deployments in scope.", 'http.component:"Joomla"'),
                QueryEntry("nginx", "Inventory nginx web servers in scope.", 'product:nginx port:80,443'),
                QueryEntry("Apache HTTPD", "Inventory Apache HTTPD servers in scope.", 'product:"Apache httpd"'),
                QueryEntry("Microsoft IIS", "Inventory IIS web servers in scope.", 'product:"Microsoft IIS httpd"'),
                QueryEntry("Apache Tomcat", "Inventory Tomcat instances in scope.", 'product:"Apache Tomcat"'),
            ),
        ),
        QueryCategory(
            key="geo",
            title="Geography",
            entries=(
                QueryEntry("country", "Filter by 2-letter ISO country code.", 'country:US'),
                QueryEntry("city", "Filter by city name.", 'city:"San Francisco"'),
                QueryEntry("region", "Filter by region/state code.", 'region:CA'),
                QueryEntry("geo", "Filter by latitude,longitude[,radius_km].", 'geo:37.77,-122.42,10'),
            ),
        ),
        QueryCategory(
            key="metadata",
            title="Timestamps, Flags & Exposure Tracking",
            entries=(
                QueryEntry("after", "Results indexed after date (dd/mm/yyyy).", 'net:203.0.113.0/24 after:01/01/2026'),
                QueryEntry("before", "Results indexed before date (dd/mm/yyyy).", 'net:203.0.113.0/24 before:31/12/2026'),
                QueryEntry("has_ipv6", "Filter hosts with associated IPv6 records.", 'net:203.0.113.0/24 has_ipv6:true'),
                QueryEntry("has_ssl", "Filter services presenting SSL/TLS.", 'net:203.0.113.0/24 has_ssl:true'),
                QueryEntry("has_screenshot", "Filter hosts with UI screenshots.", 'net:203.0.113.0/24 has_screenshot:true'),
                QueryEntry("has_vuln", "Filter authorized assets tagged with CVEs.", 'net:203.0.113.0/24 has_vuln:true'),
                QueryEntry("vuln", "Check authorized assets for a specific CVE.", 'net:203.0.113.0/24 vuln:CVE-2024-0001'),
            ),
        ),
        QueryCategory(
            key="combinations",
            title="Scoped Multi-Filter Inventory Recipes",
            entries=(
                QueryEntry("CIDR + CMS", "WordPress sites strictly inside an authorized CIDR.", 'net:203.0.113.0/24 http.html:"WordPress"'),
                QueryEntry("Hostname + TLS", "Expired certificates on an authorized domain.", 'hostname:example.com ssl.cert.expired:true'),
                QueryEntry("ASN + Web", "HTTP 200 web endpoints inside an authorized ASN.", 'asn:AS64500 http.status:200'),
                QueryEntry("CIDR + Non-standard HTTPS", "TLS services on alternate ports.", 'net:203.0.113.0/24 ssl -port:443'),
                QueryEntry("Domain + Cert CN", "Assets presenting certs for a root domain.", 'ssl.cert.subject.cn:"example.com"'),
            ),
        ),
    ),
)

FOFA_CATALOG = ProviderQueryCatalog(
    provider="fofa",
    display_name="FOFA",
    docs_url="https://en.fofa.info/api",
    notes=(
        "FOFA uses `field=\"value\"` syntax. This tool automatically Base64-encodes your query into `qbase64` for the API.",
        "Operators: `=` (contains/match), `==` (exact match), `!=` (exclude), `*=` (wildcard on supported fields), `&&` (AND), `||` (OR), `()` (grouping).",
        "Always pair broad technology queries with an authorized scope.json (and prefer scoping with cidr=, asn=, or domain=).",
        "Use `python main.py collect --provider fofa --query '<query>' --scope scope.json`.",
    ),
    categories=(
        QueryCategory(
            key="operators",
            title="Query Operators & Logic",
            entries=(
                QueryEntry("=", "Contains / standard match.", 'title="WordPress"'),
                QueryEntry("==", "Exact string match.", 'protocol=="https"'),
                QueryEntry("!=", "Exclude matching value.", 'port!="443"'),
                QueryEntry("*=", "Fuzzy wildcard match (* and ?).", 'host*="*staging*.example.com"'),
                QueryEntry("&&", "Logical AND (combine required conditions).", 'domain="example.com" && port=="443"'),
                QueryEntry("||", "Logical OR (match either condition).", 'port=="80" || port=="443"'),
                QueryEntry("()", "Group conditions to control precedence.", 'domain="example.com" && (port=="80" || port=="443")'),
            ),
        ),
        QueryCategory(
            key="network",
            title="Network, Scope & Infrastructure",
            entries=(
                QueryEntry("ip", "Match a specific IP address.", 'ip=="203.0.113.10"'),
                QueryEntry("cidr", "Filter by IPv4 CIDR network block.", 'cidr="203.0.113.0/24"'),
                QueryEntry("asn", "Filter by Autonomous System Number (numeric).", 'asn="64500"'),
                QueryEntry("org", "Filter by organization name.", 'org="Example Corp"'),
                QueryEntry("domain", "Filter by root domain name.", 'domain="example.com"'),
                QueryEntry("host", "Filter by hostname or subdomain.", 'host="app.example.com"'),
                QueryEntry("port", "Filter by service port.", 'port="443"'),
                QueryEntry("protocol", "Filter by protocol (http, https, ssh, ftp, etc.).", 'protocol="https"'),
            ),
        ),
        QueryCategory(
            key="http",
            title="HTTP, Headers & Web Content",
            entries=(
                QueryEntry("body", "Search HTTP response body content.", 'body="WordPress"'),
                QueryEntry("title", "Search HTML <title> text.", 'title="Example Portal"'),
                QueryEntry("header", "Search raw HTTP response headers.", 'header="Server: nginx"'),
                QueryEntry("server", "Filter by web server fingerprint string.", 'server="nginx"'),
                QueryEntry("status_code", "Filter by HTTP status code.", 'status_code="200"'),
                QueryEntry("icon_hash", "Match a favicon hash.", 'icon_hash="-123456789"'),
                QueryEntry("banner", "Search raw service banner text.", 'banner="OpenSSH"'),
            ),
        ),
        QueryCategory(
            key="tls",
            title="SSL / TLS & Certificates",
            entries=(
                QueryEntry("cert", "Search SSL/TLS certificate details.", 'cert="example.com"'),
                QueryEntry("cert.subject.cn", "Match certificate Subject Common Name.", 'cert.subject.cn="example.com"'),
                QueryEntry("cert.issuer.cn", "Match certificate Issuer Common Name.", 'cert.issuer.cn="Let\'s Encrypt"'),
                QueryEntry("jarm", "Match server JARM TLS fingerprint.", 'jarm="<jarm_hash>"'),
            ),
        ),
        QueryCategory(
            key="cms",
            title="Common Web Stack & CMS Inventory",
            entries=(
                QueryEntry("WordPress (body)", "Inventory WordPress sites in scope.", 'body="WordPress"'),
                QueryEntry("WordPress (path)", "Match WordPress static asset references.", 'body="wp-content"'),
                QueryEntry("Drupal", "Inventory Drupal sites in scope.", 'header="X-Generator: Drupal"'),
                QueryEntry("nginx", "Inventory nginx servers in scope.", 'server="nginx"'),
                QueryEntry("Apache HTTPD", "Inventory Apache servers in scope.", 'server="Apache"'),
                QueryEntry("Microsoft IIS", "Inventory IIS servers in scope.", 'server="Microsoft-IIS"'),
                QueryEntry("Swagger UI", "Locate API docs portals in scope.", 'title="Swagger UI"'),
            ),
        ),
        QueryCategory(
            key="geo",
            title="Geography",
            entries=(
                QueryEntry("country", "Filter by 2-letter ISO country code.", 'country="US"'),
                QueryEntry("country_name", "Filter by full country name.", 'country_name="United States"'),
                QueryEntry("region", "Filter by state/region.", 'region="California"'),
                QueryEntry("city", "Filter by city name.", 'city="San Francisco"'),
            ),
        ),
        QueryCategory(
            key="combinations",
            title="Scoped Multi-Filter Inventory Recipes",
            entries=(
                QueryEntry("CIDR + CMS", "WordPress sites strictly inside an authorized CIDR.", 'cidr="203.0.113.0/24" && body="WordPress"'),
                QueryEntry("Domain + Alt HTTPS", "HTTPS services on non-standard ports.", 'domain="example.com" && protocol="https" && port!="443"'),
                QueryEntry("ASN + Live Web", "HTTP 200 endpoints inside an authorized ASN.", 'asn="64500" && status_code="200"'),
                QueryEntry("Domain + Cert", "TLS assets carrying your domain certificate.", 'cert="example.com" && protocol="https"'),
                QueryEntry("Host + Header", "nginx servers serving a specific host.", 'host="example.com" && header="nginx"'),
            ),
        ),
    ),
)

CATALOGS: dict[str, ProviderQueryCatalog] = {
    "shodan": SHODAN_CATALOG,
    "fofa": FOFA_CATALOG,
}


def get_catalog(provider: str) -> ProviderQueryCatalog:
    """Return the query catalog for a supported provider name."""
    key = provider.strip().lower()
    if key not in CATALOGS:
        raise ValueError(f"No query catalog for {provider!r}. Supported: {', '.join(CATALOGS)}")
    return CATALOGS[key]


def list_categories(catalogs: list[ProviderQueryCatalog]) -> list[str]:
    """Return unique ordered category keys across the selected catalogs."""
    seen: list[str] = []
    for catalog in catalogs:
        for category in catalog.categories:
            if category.key not in seen:
                seen.append(category.key)
    return seen


def filter_catalog(
    catalog: ProviderQueryCatalog,
    *,
    category: str | None = None,
    search: str | None = None,
) -> ProviderQueryCatalog:
    """Filter a catalog by category key and/or case-insensitive keyword."""
    cat_filter = category.strip().lower() if category and category.strip() else None
    needle = search.strip().lower() if search and search.strip() else None

    filtered_categories: list[QueryCategory] = []
    for cat in catalog.categories:
        if cat_filter and cat.key.lower() != cat_filter:
            continue
        if needle:
            matched_entries = tuple(
                entry
                for entry in cat.entries
                if needle in entry.syntax.lower()
                or needle in entry.description.lower()
                or needle in entry.example.lower()
                or needle in cat.key.lower()
                or needle in cat.title.lower()
            )
            if not matched_entries:
                continue
            filtered_categories.append(
                QueryCategory(key=cat.key, title=cat.title, entries=matched_entries)
            )
        else:
            filtered_categories.append(cat)

    return ProviderQueryCatalog(
        provider=catalog.provider,
        display_name=catalog.display_name,
        docs_url=catalog.docs_url,
        notes=catalog.notes,
        categories=tuple(filtered_categories),
    )


def format_query_catalog(catalogs: list[ProviderQueryCatalog]) -> str:
    """Render one or more provider query catalogs as readable terminal output."""
    lines: list[str] = []
    sep = "=" * 72

    for idx, catalog in enumerate(catalogs):
        if idx > 0:
            lines.append("")
        lines.extend(
            [
                sep,
                f"{catalog.display_name} Query Reference",
                f"Docs: {catalog.docs_url}",
                sep,
            ]
        )
        for note in catalog.notes:
            lines.append(f"  * {note}")

        if not catalog.categories:
            lines.extend(["", "  No matching queries found for the selected filter."])
            continue

        for cat in catalog.categories:
            lines.extend(["", f"[{cat.key}] {cat.title}", "-" * 72])
            for entry in cat.entries:
                lines.append(f"  {entry.syntax:<24} {entry.description}")
                lines.append(f"    Example: {entry.example}")

    return "\n".join(lines)


def catalogs_to_dict(catalogs: list[ProviderQueryCatalog]) -> dict[str, Any]:
    """Serialize catalogs to a JSON-friendly dictionary."""
    return {
        catalog.provider: {
            "display_name": catalog.display_name,
            "docs_url": catalog.docs_url,
            "notes": list(catalog.notes),
            "categories": {
                cat.key: {
                    "title": cat.title,
                    "entries": [
                        {
                            "syntax": entry.syntax,
                            "description": entry.description,
                            "example": entry.example,
                        }
                        for entry in cat.entries
                    ],
                }
                for cat in catalog.categories
            },
        }
        for catalog in catalogs
    }
