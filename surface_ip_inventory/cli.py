"""Command-line interface for surface-ip-inventory."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading
from dataclasses import replace
from pathlib import Path

from surface_ip_inventory import __version__
from surface_ip_inventory.banner import render_banner
from surface_ip_inventory.config import DEFAULT_OUTPUT_TXT, AppConfig, redact_secrets
from surface_ip_inventory.core.collector import run_collection
from surface_ip_inventory.core.dorks import format_google_dorks, generate_google_dorks
from surface_ip_inventory.core.exporter import format_terminal_summary
from surface_ip_inventory.core.query_catalog import (
    catalogs_to_dict,
    filter_catalog,
    format_query_catalog,
    get_catalog,
    list_categories,
)
from surface_ip_inventory.core.scope_filter import ScopeError, ScopeFilter
from surface_ip_inventory.providers import (
    FREE_DOMAIN_PROVIDERS,
    FREE_PROVIDERS,
    KEYED_PROVIDERS,
    OPTIONAL_DORK_PROVIDERS,
    PROVIDER_ORDER,
    BaseProvider,
    build_providers,
)
from surface_ip_inventory.providers.urlscan import translate_query_for_urlscan
from surface_ip_inventory.updater import perform_update


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )
    # Prevent HTTP clients from logging request URLs containing API keys (e.g. ?key=...).
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Expected positive integer, got {value!r}") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError(f"Value must be >= 1, got {parsed}")
    return parsed


def _positive_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Expected positive number, got {value!r}") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError(f"Value must be > 0, got {parsed}")
    return parsed


def _add_credential_args(parser: argparse.ArgumentParser) -> None:
    """Attach optional CLI API credential override flags to a subcommand parser."""
    creds = parser.add_argument_group(
        "API credentials (optional; overrides .env and environment variables)",
        description=(
            "Note: Prefer .env or environment variables on shared systems so keys "
            "are not saved in shell history."
        ),
    )
    creds.add_argument("--shodan-key", default=None, help="Shodan API key (SHODAN_API_KEY).")
    creds.add_argument("--fofa-key", default=None, help="FOFA API key (FOFA_KEY).")
    creds.add_argument("--fofa-email", default=None, help="FOFA account email (FOFA_EMAIL, optional).")
    creds.add_argument("--censys-id", default=None, help="Censys Search v2 API ID (CENSYS_API_ID).")
    creds.add_argument(
        "--censys-secret", default=None, help="Censys Search v2 API secret (CENSYS_API_SECRET)."
    )
    creds.add_argument(
        "--censys-token",
        default=None,
        help="Censys Platform API v3 Bearer token (CENSYS_API_TOKEN).",
    )
    creds.add_argument(
        "--censys-org-id",
        default=None,
        help="Censys Platform API v3 organization ID (CENSYS_ORG_ID, optional).",
    )
    creds.add_argument("--zoomeye-key", default=None, help="ZoomEye API key (ZOOMEYE_API_KEY).")
    creds.add_argument(
        "--urlscan-key",
        default=None,
        help="Optional URLScan.io API key for higher limits (not required).",
    )
    creds.add_argument(
        "--searxng-url",
        default=None,
        help="Optional self-hosted SearXNG JSON API URL (e.g. http://localhost:8080) for dork queries.",
    )


def _apply_cli_credentials(config: AppConfig, args: argparse.Namespace) -> AppConfig:
    """Return a copy of config with non-empty CLI API key flags taking precedence."""
    field_map = {
        "shodan_api_key": getattr(args, "shodan_key", None),
        "fofa_key": getattr(args, "fofa_key", None),
        "fofa_email": getattr(args, "fofa_email", None),
        "censys_api_id": getattr(args, "censys_id", None),
        "censys_api_secret": getattr(args, "censys_secret", None),
        "censys_api_token": getattr(args, "censys_token", None),
        "censys_org_id": getattr(args, "censys_org_id", None),
        "zoomeye_api_key": getattr(args, "zoomeye_key", None),
        "urlscan_api_key": getattr(args, "urlscan_key", None),
        "searxng_url": getattr(args, "searxng_url", None),
    }
    updates = {
        attr: value.strip()
        for attr, value in field_map.items()
        if isinstance(value, str) and value.strip()
    }
    return replace(config, **updates) if updates else config


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="surface-ip-inventory",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            f"{render_banner()}\n\n"
            "Authorized external attack-surface IP collection CLI using official\n"
            "internet asset-search APIs (Shodan, FOFA, Censys, ZoomEye)."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Check GitHub for new updates and install them safely (git fast-forward or pip upgrade).",
    )
    parser.add_argument(
        "--break-system-packages",
        action="store_true",
        help=(
            "With --update on PEP 668 systems (e.g. Kali Linux/Debian), explicitly allow "
            "pip to upgrade inside an externally-managed system Python."
        ),
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Hide the ASCII art banner in terminal output.",
    )
    parser.add_argument(
        "--env-file",
        default=None,
        help="Optional path to a .env file containing API credentials.",
    )
    subparsers = parser.add_subparsers(dest="command", required=False)

    # `providers` subcommand
    providers_parser = subparsers.add_parser(
        "providers",
        help="List supported providers, credential configuration status, and docs links.",
    )
    _add_credential_args(providers_parser)

    # `queries` subcommand (separate options for Shodan and FOFA query catalogs)
    queries = subparsers.add_parser(
        "queries",
        help="List search filters, operators, and example queries for Shodan and/or FOFA.",
    )
    queries.add_argument(
        "--shodan",
        action="store_true",
        help="Show Shodan search filters and example asset-discovery queries.",
    )
    queries.add_argument(
        "--fofa",
        action="store_true",
        help="Show FOFA search operators, fields, and example asset-discovery queries.",
    )
    queries.add_argument(
        "--all",
        action="store_true",
        help="Show query catalogs for both Shodan and FOFA.",
    )
    queries.add_argument(
        "--dorks",
        metavar="QUERY",
        help="Generate copy-pasteable Google Dork queries for a domain or keyword (no scraping).",
    )
    queries.add_argument(
        "--category",
        help="Filter by category (e.g. network, http, tls, services, cms, geo, metadata, operators, combinations).",
    )
    queries.add_argument(
        "--search",
        help="Filter entries matching a keyword (case-insensitive).",
    )
    queries.add_argument(
        "--list-categories",
        action="store_true",
        help="List available category names for the selected provider(s).",
    )
    queries.add_argument(
        "--json",
        action="store_true",
        help="Output the query catalog in JSON format.",
    )

    # `collect` subcommand
    collect = subparsers.add_parser(
        "collect",
        help="Collect, validate, deduplicate, and scope-filter IP addresses from official APIs.",
    )
    _add_credential_args(collect)
    selection = collect.add_mutually_exclusive_group(required=True)
    selection.add_argument(
        "--provider",
        choices=PROVIDER_ORDER,
        help="Single provider to query.",
    )
    selection.add_argument(
        "--providers",
        help="Comma-separated list of providers to query (e.g. shodan,fofa).",
    )
    selection.add_argument(
        "--all",
        action="store_true",
        help="Query all providers whose credentials are configured.",
    )

    collect.add_argument(
        "--scope",
        required=False,
        default=None,
        help=(
            "Optional path to scope.json defining authorized CIDRs, ASNs, and domains. "
            "When omitted, all valid IPs returned by your API query are kept."
        ),
    )
    collect.add_argument(
        "--query",
        help="Search query when using a single --provider.",
    )
    collect.add_argument(
        "--shodan-query",
        help='Provider-specific Shodan query (e.g. http.html:"WordPress").',
    )
    collect.add_argument(
        "--fofa-query",
        help='Provider-specific FOFA query (e.g. body="WordPress").',
    )
    collect.add_argument(
        "--censys-query",
        help="Provider-specific Censys query.",
    )
    collect.add_argument(
        "--zoomeye-query",
        help="Provider-specific ZoomEye query.",
    )
    collect.add_argument(
        "--urlscan-query",
        help="Provider-specific URLScan.io query (free, no API key required).",
    )
    collect.add_argument(
        "--hackertarget-query",
        help="Domain query for HackerTarget hostsearch (free, no API key required).",
    )
    collect.add_argument(
        "--crtsh-query",
        help="Domain query for crt.sh CT logs (free, no API key required).",
    )
    collect.add_argument(
        "--certspotter-query",
        help="Domain query for Cert Spotter CT logs (free, no API key required).",
    )
    collect.add_argument(
        "--searxng-query",
        help="Search/dork query for a user-configured SearXNG JSON API (--searxng-url).",
    )
    collect.add_argument(
        "--no-resolve-dns",
        action="store_true",
        help="Disable OS DNS resolution for CT/SearXNG hostname-only sources.",
    )
    collect.add_argument(
        "--queries-file",
        help="Optional JSON file mapping provider names to provider-specific queries.",
    )
    collect.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT_TXT),
        help="Path for the clean IP TXT output file (default: results/ips.txt).",
    )
    collect.add_argument(
        "--append",
        action="store_true",
        help=(
            "Merge new in-scope IPs with any existing valid IPs in --output while "
            "removing duplicates and keeping the file sorted."
        ),
    )
    collect.add_argument(
        "--max-results",
        type=_positive_int,
        default=None,
        help="Maximum raw records to retrieve per provider (default: 100 or DEFAULT_MAX_RESULTS).",
    )
    collect.add_argument(
        "--top",
        type=_positive_int,
        default=10,
        help="Maximum IPs to display per provider in the terminal summary (default: 10).",
    )
    collect.add_argument(
        "--timeout",
        type=_positive_float,
        default=None,
        help="HTTP timeout per request in seconds (default: 20).",
    )
    collect.add_argument(
        "--authorized",
        action="store_true",
        help=(
            "Explicitly acknowledge that you own or have written authorization to assess "
            "all targets in --scope (required in non-interactive shells)."
        ),
    )
    collect.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging (API credentials remain redacted).",
    )

    return parser


def _load_queries_file(path: str | None) -> dict[str, str]:
    if not path:
        return {}
    file_path = Path(path)
    if not file_path.is_file():
        raise ValueError(f"Queries file not found: {file_path}")
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to read queries file {file_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Queries file must contain a JSON object mapping provider names to query strings.")

    result: dict[str, str] = {}
    for key, value in data.items():
        name = str(key).strip().lower()
        if name not in PROVIDER_ORDER:
            raise ValueError(f"Unknown provider {key!r} in queries file.")
        if isinstance(value, str) and value.strip():
            result[name] = value.strip()
    return result


def _resolve_selected_providers(
    args: argparse.Namespace,
    all_providers: dict[str, BaseProvider],
) -> list[str]:
    if args.provider:
        return [args.provider]
    if args.providers:
        selected: list[str] = []
        for raw in args.providers.split(","):
            name = raw.strip().lower()
            if not name:
                continue
            if name not in all_providers:
                raise ValueError(
                    f"Unknown provider {raw!r}. Supported: {', '.join(PROVIDER_ORDER)}"
                )
            if name not in selected:
                selected.append(name)
        if not selected:
            raise ValueError("At least one valid provider must be specified with --providers.")
        return selected

    configured_keyed = [name for name in KEYED_PROVIDERS if all_providers[name].is_configured()]
    if configured_keyed:
        return configured_keyed
    # No paid/keyed API credentials set: fan out across all free no-key providers
    # (plus SearXNG if SEARXNG_URL / --searxng-url is configured).
    selected = list(FREE_PROVIDERS)
    for opt_name in OPTIONAL_DORK_PROVIDERS:
        opt_provider = all_providers.get(opt_name)
        if opt_provider is not None and opt_provider.is_configured():
            selected.append(opt_name)
    return selected


def _resolve_queries(
    args: argparse.Namespace,
    selected: list[str],
    config: AppConfig,
) -> dict[str, str]:
    free_set = set(FREE_PROVIDERS) | set(OPTIONAL_DORK_PROVIDERS)
    is_free_all = bool(args.all and set(selected).issubset(free_set))
    if args.query and len(selected) > 1 and not is_free_all:
        raise ValueError(
            "--query can only be used with a single --provider. Use provider-specific flags "
            "(--shodan-query, --fofa-query, --censys-query, --zoomeye-query, --urlscan-query, "
            "--hackertarget-query, --crtsh-query, --certspotter-query, --searxng-query), "
            "--queries-file, or environment variables."
        )

    queries: dict[str, str] = dict(config.default_queries)
    queries.update(_load_queries_file(args.queries_file))

    flag_overrides = {
        "shodan": args.shodan_query,
        "fofa": args.fofa_query,
        "censys": args.censys_query,
        "zoomeye": args.zoomeye_query,
        "urlscan": args.urlscan_query,
        "hackertarget": args.hackertarget_query,
        "crtsh": args.crtsh_query,
        "certspotter": args.certspotter_query,
        "searxng": args.searxng_query,
    }
    for name, value in flag_overrides.items():
        if value and value.strip():
            queries[name] = value.strip()

    if args.query:
        if not args.query.strip():
            raise ValueError("--query must not be empty.")
        raw_q = args.query.strip()
        if is_free_all:
            urlscan_q, dom = translate_query_for_urlscan(raw_q)
            queries.setdefault("urlscan", urlscan_q)
            if dom:
                for dom_provider in FREE_DOMAIN_PROVIDERS:
                    queries.setdefault(dom_provider, dom)
                if "searxng" in selected:
                    queries.setdefault("searxng", f"site:{dom}")
            elif "searxng" in selected:
                dorks = generate_google_dorks(raw_q)
                queries.setdefault("searxng", dorks[0] if dorks else raw_q)
        else:
            queries[selected[0]] = raw_q

    resolved: dict[str, str] = {}
    missing_queries: list[str] = []
    for name in selected:
        q = queries.get(name, "").strip()
        if q:
            resolved[name] = q
        else:
            missing_queries.append(name)

    if missing_queries and not args.all:
        raise ValueError(
            f"Missing search query for provider(s): {', '.join(missing_queries)}. "
            "Supply --query (single provider), --<provider>-query, --queries-file, "
            "or set <PROVIDER>_QUERY in your .env file."
        )
    if args.all and not resolved:
        raise ValueError(
            "No queries configured for any configured provider. Supply --shodan-query / "
            "--fofa-query / --censys-query / --zoomeye-query, --queries-file, or "
            "SHODAN_QUERY / FOFA_QUERY / CENSYS_QUERY / ZOOMEYE_QUERY in .env."
        )
    if missing_queries and args.all:
        logging.getLogger(__name__).info(
            "Skipping configured provider(s) with no query supplied: %s",
            ", ".join(missing_queries),
        )

    return resolved


def _confirm_authorization(
    scope: ScopeFilter | None,
    scope_path: str | None,
    authorized_flag: bool,
) -> bool:
    if authorized_flag:
        return True

    print("Authorization Notice", file=sys.stderr)
    if scope is not None and scope_path is not None:
        print(f"Loaded scope from: {scope_path}", file=sys.stderr)
        print(scope.format_summary(), file=sys.stderr)
    else:
        print(
            "Warning: No --scope file provided (unscoped collection). All valid IPs "
            "returned by the API query will be saved.",
            file=sys.stderr,
        )
    print(
        "This tool must ONLY be used in accordance with your authorization and each "
        "provider's Terms of Service.",
        file=sys.stderr,
    )

    if not sys.stdin.isatty():
        print(
            "Error: Non-interactive session detected. Pass --authorized to explicitly confirm "
            "authorization.",
            file=sys.stderr,
        )
        return False

    try:
        answer = input("Type 'YES' to confirm you are authorized to run this collection: ")
    except (EOFError, KeyboardInterrupt):
        print("\nAuthorization not confirmed. Aborting.", file=sys.stderr)
        return False

    if answer.strip() != "YES":
        print("Authorization not confirmed. Aborting.", file=sys.stderr)
        return False
    return True


def _cmd_queries(args: argparse.Namespace) -> int:
    if args.dorks:
        dorks = generate_google_dorks(args.dorks)
        if args.json:
            print(json.dumps({"query": args.dorks, "google_dorks": dorks}, indent=2))
        else:
            if not args.no_banner:
                print(render_banner())
                print()
            print(format_google_dorks(args.dorks))
        return 0

    selected_names: list[str] = []
    if args.all or args.shodan:
        selected_names.append("shodan")
    if args.all or args.fofa:
        selected_names.append("fofa")

    if not selected_names:
        print(
            "Error: Specify --shodan, --fofa, --all, or --dorks <QUERY> "
            "(e.g. `surface-ip-inventory queries --shodan` or `queries --dorks php`).",
            file=sys.stderr,
        )
        return 2

    raw_catalogs = [get_catalog(name) for name in selected_names]

    if args.list_categories:
        categories = list_categories(raw_catalogs)
        if args.json:
            print(json.dumps({"providers": selected_names, "categories": categories}, indent=2))
        else:
            print(f"Categories for {', '.join(c.display_name for c in raw_catalogs)}:")
            for cat in categories:
                print(f"  - {cat}")
        return 0

    filtered = [
        filter_catalog(catalog, category=args.category, search=args.search)
        for catalog in raw_catalogs
    ]

    if args.category:
        valid_categories = set(list_categories(raw_catalogs))
        if args.category.strip().lower() not in valid_categories:
            print(
                f"Error: Unknown category {args.category!r}. "
                f"Available: {', '.join(sorted(valid_categories))}",
                file=sys.stderr,
            )
            return 2

    if args.json:
        print(json.dumps(catalogs_to_dict(filtered), indent=2))
    else:
        if not args.no_banner:
            print(render_banner())
            print()
        print(format_query_catalog(filtered))
    return 0


def _cmd_providers(config: AppConfig, *, show_banner: bool = True) -> int:
    providers = build_providers(config)
    if show_banner:
        print(render_banner())
        print()
    print("=" * 72)
    print("Supported OSINT Asset-Search Providers")
    print("=" * 72)
    for name in PROVIDER_ORDER:
        provider = providers[name]
        if provider.is_free_no_key:
            status = "FREE (NO KEY REQUIRED)"
        else:
            status = "CONFIGURED" if provider.is_configured() else "NOT CONFIGURED"
        required = ", ".join(provider.required_env_vars) or "none"
        optional = ", ".join(provider.optional_env_vars)
        default_query = "set" if name in config.default_queries else "not set"
        facets = "yes" if provider.supports_facet_counts else "no"
        print(f"\n{provider.display_name} ({provider.name})")
        print(f"  Status        : {status} ({provider.auth_mode_label()})")
        print(f"  Required Env  : {required}")
        if optional:
            print(f"  Optional Env  : {optional}")
        print(f"  Facet Counts  : {facets}")
        print(f"  Default Query : {default_query}")
        print(f"  API Docs      : {provider.docs_url}")
    print("\n" + "=" * 72)
    return 0


def _cmd_collect(args: argparse.Namespace, config: AppConfig) -> int:
    _configure_logging(args.verbose)

    if args.timeout is not None:
        config = replace(config, request_timeout=args.timeout)

    max_results = args.max_results if args.max_results is not None else config.default_max_results

    scope: ScopeFilter | None = None
    if args.scope:
        try:
            scope = ScopeFilter.from_file(args.scope)
        except ScopeError as exc:
            print(f"Scope error: {exc}", file=sys.stderr)
            return 2

    all_providers = (
        build_providers(config, resolve_dns=False)
        if args.no_resolve_dns
        else build_providers(config)
    )
    try:
        selected_names = _resolve_selected_providers(args, all_providers)
        query_map = _resolve_queries(args, selected_names, config)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if not _confirm_authorization(scope, args.scope, args.authorized):
        return 2

    provider_jobs: list[tuple[BaseProvider, str]] = []
    seen_free_jobs: set[tuple[str, str]] = set()
    used_free_fallback = False
    dork_hint_query: str | None = None
    logger = logging.getLogger(__name__)

    def _enqueue_free_fanout(raw_query: str, source_label: str) -> None:
        nonlocal used_free_fallback, dork_hint_query
        used_free_fallback = True
        dork_hint_query = dork_hint_query or raw_query
        urlscan_query, extracted_domain = translate_query_for_urlscan(raw_query)

        urlscan_provider = all_providers.get("urlscan")
        if urlscan_provider is not None and ("urlscan", urlscan_query) not in seen_free_jobs:
            logger.warning(
                "[%s] No API key configured. Falling back to free source URLScan.io "
                "(translated query: %s).",
                source_label,
                urlscan_query,
            )
            seen_free_jobs.add(("urlscan", urlscan_query))
            provider_jobs.append((urlscan_provider, urlscan_query))

        if extracted_domain:
            for dom_name in FREE_DOMAIN_PROVIDERS:
                dom_provider = all_providers.get(dom_name)
                if dom_provider is not None and (dom_name, extracted_domain) not in seen_free_jobs:
                    logger.info(
                        "[%s] Also collecting from free source %s for domain %s.",
                        source_label,
                        dom_provider.display_name,
                        extracted_domain,
                    )
                    seen_free_jobs.add((dom_name, extracted_domain))
                    provider_jobs.append((dom_provider, extracted_domain))
        else:
            logger.info(
                "[%s] Domain-only free sources (hackertarget, crtsh, certspotter) skipped "
                "for non-domain query %r.",
                source_label,
                raw_query,
            )

        searxng_provider = all_providers.get("searxng")
        if searxng_provider is not None and searxng_provider.is_configured():
            if extracted_domain:
                dork_q = f"site:{extracted_domain}"
            else:
                generated_dorks = generate_google_dorks(raw_query)
                dork_q = generated_dorks[0] if generated_dorks else raw_query
            if ("searxng", dork_q) not in seen_free_jobs:
                seen_free_jobs.add(("searxng", dork_q))
                provider_jobs.append((searxng_provider, dork_q))

    for name in selected_names:
        if name not in query_map:
            continue
        provider = all_providers[name]
        query = query_map[name]
        if provider.is_configured():
            provider_jobs.append((provider, query))
            if name in FREE_PROVIDERS or name in OPTIONAL_DORK_PROVIDERS:
                used_free_fallback = True
                dork_hint_query = dork_hint_query or (args.query or query)
            continue

        _enqueue_free_fanout(query, name)

    stop_event = threading.Event()
    is_main_thread = threading.current_thread() is threading.main_thread()
    previous_handler = signal.getsignal(signal.SIGINT) if is_main_thread else None

    def _handle_sigint(signum, frame):  # noqa: ARG001
        stop_event.set()
        raise KeyboardInterrupt

    if is_main_thread:
        signal.signal(signal.SIGINT, _handle_sigint)
    try:
        summary = run_collection(
            providers=provider_jobs,
            scope=scope,
            scope_path=args.scope,
            max_results=max_results,
            output_txt=args.output,
            secrets_to_redact=config.secret_values(),
            top_n=args.top,
            append_txt=args.append,
            stop_event=stop_event,
        )
    finally:
        if is_main_thread and previous_handler is not None:
            signal.signal(signal.SIGINT, previous_handler)

    print(format_terminal_summary(summary, include_banner=not args.no_banner))
    if used_free_fallback and dork_hint_query:
        dork_block = format_google_dorks(dork_hint_query)
        if dork_block:
            print()
            print(dork_block)

    if summary.interrupted:
        return 130
    if summary.provider_stats and all(stat.status == "failed" for stat in summary.provider_stats):
        return 1
    return 0


def _cmd_update(*, break_system_packages: bool = False) -> int:
    result = perform_update(break_system_packages=break_system_packages)
    stream = sys.stdout if result.ok else sys.stderr
    print(result.message, file=stream)
    for detail in result.details:
        print(f"  {detail}", file=stream)
    return 0 if result.ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.update:
        try:
            return _cmd_update(break_system_packages=args.break_system_packages)
        except KeyboardInterrupt:
            print("\nUpdate cancelled by user.", file=sys.stderr)
            return 130

    if not args.command:
        parser.error("the following arguments are required: command (or pass --update)")

    config = AppConfig.from_env(env_file=args.env_file)
    config = _apply_cli_credentials(config, args)

    try:
        if args.command == "providers":
            return _cmd_providers(config, show_banner=not args.no_banner)
        if args.command == "queries":
            return _cmd_queries(args)
        if args.command == "collect":
            return _cmd_collect(args, config)
    except KeyboardInterrupt:
        print("\nInterrupted by user (Ctrl+C).", file=sys.stderr)
        return 130
    except Exception as exc:
        safe = redact_secrets(str(exc), config.secret_values())
        print(f"Fatal error: {safe}", file=sys.stderr)
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
