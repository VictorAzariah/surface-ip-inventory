"""Output exporters (TXT, CSV, JSON, error log) and terminal summary formatting."""

from __future__ import annotations

import csv
import json
import os
import tempfile
from dataclasses import asdict
from pathlib import Path

from surface_ip_inventory.banner import render_banner
from surface_ip_inventory.core.ip_validator import sort_ips, validate_ip
from surface_ip_inventory.core.models import CollectionSummary

SEPARATOR = "=" * 40


def load_existing_ips(path: Path) -> tuple[list[str], int]:
    """Read and validate existing IPs from a TXT file for duplicate-free merging."""
    if not path.is_file():
        return [], 0
    valid: list[str] = []
    skipped = 0
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        canonical = validate_ip(line)
        if canonical is None:
            skipped += 1
        else:
            valid.append(canonical)
    return valid, skipped


def _atomic_write_text(path: Path, content: str) -> None:
    """Write text atomically inside the target directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _write_clean_ips_txt(
    summary: CollectionSummary,
    path: Path,
    *,
    append: bool = False,
) -> tuple[int, int]:
    """Write strictly unique, valid, sorted IP addresses — one per line, nothing else.

    Returns (final_unique_count, skipped_invalid_existing_count).
    """
    candidates = [item.ip for item in summary.ips]
    skipped_existing = 0
    if append:
        existing_ips, skipped_existing = load_existing_ips(path)
        candidates.extend(existing_ips)
    clean_ips = sort_ips(candidates)
    content = "\n".join(clean_ips) + ("\n" if clean_ips else "")
    _atomic_write_text(path, content)
    return len(clean_ips), skipped_existing


def _write_summary_csv(summary: CollectionSummary, path: Path) -> None:
    """Write metadata summary CSV without fabricating unavailable API counts."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "ip",
        "ip_version",
        "providers",
        "api_facet_count",
        "provider_facet_counts",
        "observed_records",
        "scope_matches",
        "asns",
        "domains",
        "ports",
        "orgs",
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for item in summary.ips:
            facet_breakdown = ";".join(
                f"{provider}={count}"
                for provider, count in item.provider_facet_counts.items()
            )
            writer.writerow(
                {
                    "ip": item.ip,
                    "ip_version": item.ip_version,
                    "providers": ";".join(item.providers),
                    "api_facet_count": (
                        "" if item.max_api_facet_count is None else item.max_api_facet_count
                    ),
                    "provider_facet_counts": facet_breakdown,
                    "observed_records": item.observed_records,
                    "scope_matches": ";".join(item.scope_matches),
                    "asns": ";".join(item.asns),
                    "domains": ";".join(item.domains),
                    "ports": ";".join(str(p) for p in item.ports),
                    "orgs": ";".join(item.orgs),
                }
            )


def _write_summary_json(summary: CollectionSummary, path: Path) -> None:
    """Write collection statistics and metadata as structured JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "started_at": summary.started_at,
        "finished_at": summary.finished_at,
        "interrupted": summary.interrupted,
        "scope_path": summary.scope_path,
        "scope": summary.scope_summary,
        "outputs": {
            "ips_txt": summary.output_txt,
            "summary_csv": summary.output_csv,
            "summary_json": summary.output_json,
            "errors_log": summary.output_errors_log,
        },
        "totals": {
            "unique_in_scope_ips": summary.total_unique_ips,
            "duplicates_removed": summary.total_duplicates_removed,
            "cross_provider_duplicates": summary.cross_provider_duplicates,
            "out_of_scope_unique_ips": summary.total_out_of_scope_unique_ips,
            "out_of_scope_records": summary.total_out_of_scope_records,
            "invalid_ips": summary.total_invalid_ips,
            "error_count": len(summary.errors),
        },
        "providers": [asdict(stat) for stat in summary.provider_stats],
        "errors": summary.errors,
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8", newline="\n")


def _write_errors_log(summary: CollectionSummary, path: Path) -> None:
    """Write provider errors to errors.log (cleared on each collection run)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"[{summary.finished_at}] [{entry['provider']}] {entry['message']}"
        for entry in summary.errors
    ]
    content = "\n".join(lines) + ("\n" if lines else "")
    path.write_text(content, encoding="utf-8", newline="\n")


def export_results(
    summary: CollectionSummary,
    *,
    output_txt: Path | None = None,
    output_csv: Path | None = None,
    output_json: Path | None = None,
    errors_log: Path | None = None,
    append_txt: bool = False,
) -> tuple[int, int]:
    """Persist ips.txt (guaranteed unique) and supporting CSV, JSON, and error log files.

    Returns (written_unique_ips_count, skipped_invalid_existing_count).
    """
    txt_path = Path(output_txt) if output_txt is not None else Path(summary.output_txt)
    csv_path = Path(output_csv) if output_csv is not None else Path(summary.output_csv)
    json_path = Path(output_json) if output_json is not None else Path(summary.output_json)
    log_path = Path(errors_log) if errors_log is not None else Path(summary.output_errors_log)

    written_count, skipped_existing = _write_clean_ips_txt(summary, txt_path, append=append_txt)
    _write_summary_csv(summary, csv_path)
    _write_summary_json(summary, json_path)
    _write_errors_log(summary, log_path)
    return written_count, skipped_existing


def format_terminal_summary(summary: CollectionSummary, *, include_banner: bool = True) -> str:
    """Format a Shodan-facet-inspired terminal summary report."""
    lines: list[str] = []
    if include_banner:
        lines.extend([render_banner(), ""])
    else:
        lines.extend([SEPARATOR, "       OSINT IP COLLECTION TOOL", SEPARATOR, ""])

    if summary.scope_path is None:
        lines.extend(["Scope          : Unscoped (no --scope filter)", ""])

    for index, stat in enumerate(summary.provider_stats):
        if index > 0:
            lines.append("-" * 40)
            lines.append("")

        total_label = (
            "N/A" if stat.total_results is None else str(stat.total_results)
        )
        oos_label = (
            "0 (unscoped)"
            if summary.scope_path is None
            else str(stat.out_of_scope_unique_ips)
        )
        lines.extend(
            [
                f"Provider       : {stat.display_name}",
                f"Search Query   : {stat.query}",
                f"Status         : {stat.status}",
                f"Total Results  : {total_label}",
                f"Raw Records    : {stat.raw_records}",
                f"Collected IPs  : {stat.in_scope_unique_ips}",
                f"Duplicates     : {stat.duplicate_records}",
                f"Out-of-Scope   : {oos_label}",
            ]
        )

        if stat.invalid_ips:
            lines.append(f"Invalid IPs    : {stat.invalid_ips}")
        if stat.truncated:
            lines.append("Note           : Results capped by --max-results or API limit")

        if stat.top_ips:
            lines.append("")
            if stat.has_api_facet_counts:
                lines.append("Top Matching IPs:")
                for ip_str, count in stat.top_ips:
                    count_text = "N/A" if count is None else str(count)
                    lines.append(f"{ip_str:<25}{count_text}")
            else:
                lines.append("Collected In-Scope IPs (API does not provide per-IP counts):")
                for ip_str, _ in stat.top_ips:
                    lines.append(f"{ip_str:<25}N/A")

        if stat.warnings:
            lines.append("")
            for warning in stat.warnings:
                lines.append(f"Warning        : {warning}")

        if stat.errors:
            lines.append("")
            for error in stat.errors:
                lines.append(f"Error          : {error}")

        lines.append("")

    if len(summary.provider_stats) > 1:
        lines.extend(
            [
                "-" * 40,
                f"Total Unique   : {summary.total_unique_ips}",
                f"Cross-Dupes    : {summary.cross_provider_duplicates}",
                f"Total Dupes    : {summary.total_duplicates_removed}",
                f"Total OOS IPs  : {summary.total_out_of_scope_unique_ips}",
                "",
            ]
        )

    if summary.interrupted:
        lines.extend(
            [
                "Note: Collection interrupted by user (Ctrl+C). Partial results saved.",
                "",
            ]
        )

    lines.extend(
        [
            "Output:",
            summary.output_txt,
            SEPARATOR,
        ]
    )
    return "\n".join(lines)
