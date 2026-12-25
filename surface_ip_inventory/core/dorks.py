"""Generate copy-pasteable Google Dork queries for manual authorized recon.

This module intentionally does NOT scrape Google or bypass CAPTCHAs/anti-bot checks.
"""

from __future__ import annotations

from surface_ip_inventory.core.scope_filter import normalize_domain


def generate_google_dorks(raw_query: str) -> list[str]:
    """Return defensive copy-pasteable Google Dork queries for a domain or keyword."""
    cleaned = raw_query.strip().strip('"').strip("'")
    if not cleaned:
        return []

    domain = normalize_domain(cleaned)
    if domain:
        return [
            f"site:{domain}",
            f"site:{domain} -www",
            f'site:{domain} intitle:"index of"',
            f"site:{domain} ext:php OR ext:asp OR ext:jsp",
            f"site:{domain} inurl:login OR inurl:admin OR inurl:portal",
        ]

    # Keyword / technology (e.g. php, WordPress)
    term = cleaned
    if ":" in term or "=" in term:
        for sep in (":", "="):
            if sep in term:
                term = term.split(sep, 1)[1].strip().strip('"').strip("'")
                break
    term_lower = term.lower()
    if term_lower == "php":
        return [
            "inurl:.php",
            'intext:"Powered by PHP"',
            'inurl:index.php intitle:"Welcome"',
            'inurl:wp-login.php OR inurl:wp-content',
        ]
    return [
        f'intext:"{term}"',
        f'intitle:"{term}"',
        f'inurl:"{term}"',
        f'"{term}" ext:php OR ext:html',
    ]


def format_google_dorks(raw_query: str) -> str:
    """Format copy-pasteable Google Dork suggestions with a clear non-scraping note."""
    dorks = generate_google_dorks(raw_query)
    if not dorks:
        return ""
    lines = [
        "Google Dork Suggestions (manual browser search — Google scraping is intentionally disabled):",
    ]
    for dork in dorks:
        lines.append(f"  {dork}")
    lines.append("  Tip: To run dorks via API legally, point --searxng-url at your own SearXNG instance.")
    return "\n".join(lines)
