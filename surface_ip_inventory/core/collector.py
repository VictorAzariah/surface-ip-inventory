"""Collection orchestrator coordinating provider execution, scope filtering, and export."""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone
from pathlib import Path

from surface_ip_inventory.config import redact_secrets
from surface_ip_inventory.core.deduplicator import deduplicate_and_filter
from surface_ip_inventory.core.exporter import export_results
from surface_ip_inventory.core.models import CollectionSummary, ProviderResult
from surface_ip_inventory.core.scope_filter import ScopeFilter
from surface_ip_inventory.providers.base import BaseProvider

logger = logging.getLogger(__name__)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def run_collection(
    *,
    providers: list[tuple[BaseProvider, str]],
    scope: ScopeFilter | None = None,
    scope_path: Path | str | None = None,
    max_results: int,
    output_txt: Path | str,
    secrets_to_redact: tuple[str, ...] = (),
    top_n: int = 10,
    append_txt: bool = False,
    stop_event: threading.Event | None = None,
) -> CollectionSummary:
    """Execute queries across selected providers independently and export results.

    A failure in one provider is captured and logged without aborting remaining providers.
    KeyboardInterrupt is handled gracefully so collected partial results are still saved.
    """
    started_at = _utc_now_iso()
    txt_path = Path(output_txt)
    output_dir = txt_path.parent
    csv_path = output_dir / "summary.csv"
    json_path = output_dir / "summary.json"
    errors_log_path = output_dir / "errors.log"

    results: list[ProviderResult] = []
    interrupted = False

    for provider, query in providers:
        if stop_event and stop_event.is_set():
            interrupted = True
            break

        if not provider.is_configured():
            missing = ", ".join(provider.missing_credentials())
            msg = f"Credentials missing ({missing}); skipping {provider.display_name}."
            logger.warning("[%s] %s", provider.name, msg)
            results.append(
                ProviderResult(
                    provider=provider.name,
                    display_name=provider.display_name,
                    query=query,
                    errors=[msg],
                )
            )
            continue

        logger.info(
            "Collecting from %s (max_results=%d)...",
            provider.display_name,
            max_results,
        )
        try:
            result = provider.search(query, max_results, stop_event=stop_event)
            result.errors = [redact_secrets(err, secrets_to_redact) for err in result.errors]
            result.warnings = [
                redact_secrets(warn, secrets_to_redact) for warn in result.warnings
            ]
            results.append(result)
            if result.interrupted:
                interrupted = True
                break
        except KeyboardInterrupt:
            interrupted = True
            logger.warning(
                "[%s] Interrupted by user (Ctrl+C). Saving partial results.",
                provider.name,
            )
            results.append(
                ProviderResult(
                    provider=provider.name,
                    display_name=provider.display_name,
                    query=query,
                    interrupted=True,
                    warnings=["Interrupted by user (Ctrl+C)."],
                )
            )
            break
        except Exception as exc:  # pragma: no cover - defensive isolation
            safe_message = redact_secrets(f"Unexpected provider error: {exc}", secrets_to_redact)
            logger.error("[%s] %s", provider.name, safe_message)
            results.append(
                ProviderResult(
                    provider=provider.name,
                    display_name=provider.display_name,
                    query=query,
                    errors=[safe_message],
                )
            )

    aggregation = deduplicate_and_filter(results, scope, top_n=top_n)

    all_errors: list[dict[str, str]] = []
    for stat in aggregation.provider_stats:
        for err in stat.errors:
            all_errors.append({"provider": stat.provider, "message": err})

    finished_at = _utc_now_iso()
    summary = CollectionSummary(
        started_at=started_at,
        finished_at=finished_at,
        scope_path=str(scope_path) if scope_path is not None else None,
        scope_summary=scope.summary_dict() if scope is not None else {"mode": "unscoped"},
        output_txt=str(txt_path),
        output_csv=str(csv_path),
        output_json=str(json_path),
        output_errors_log=str(errors_log_path),
        total_unique_ips=len(aggregation.ips),
        total_duplicates_removed=aggregation.total_duplicates_removed,
        cross_provider_duplicates=aggregation.cross_provider_duplicates,
        total_out_of_scope_unique_ips=aggregation.total_out_of_scope_unique_ips,
        total_out_of_scope_records=aggregation.total_out_of_scope_records,
        total_invalid_ips=aggregation.total_invalid_ips,
        provider_stats=aggregation.provider_stats,
        ips=aggregation.ips,
        errors=all_errors,
        interrupted=interrupted,
    )

    written_count, skipped_existing = export_results(
        summary,
        output_txt=txt_path,
        output_csv=csv_path,
        output_json=json_path,
        errors_log=errors_log_path,
        append_txt=append_txt,
    )
    if skipped_existing:
        logger.warning(
            "Skipped %d invalid line(s) while merging existing %s.",
            skipped_existing,
            txt_path,
        )
    if append_txt:
        logger.info(
            "Merged with existing %s: %d unique IP(s) stored without duplicates.",
            txt_path,
            written_count,
        )
    return summary
