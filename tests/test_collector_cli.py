"""End-to-end mocked tests for core.collector and main.py CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from surface_ip_inventory import cli
from surface_ip_inventory.config import AppConfig
from surface_ip_inventory.core.collector import run_collection
from surface_ip_inventory.core.models import AssetRecord, FacetEntry, ProviderResult
from surface_ip_inventory.core.scope_filter import ScopeFilter
from surface_ip_inventory.providers.base import BaseProvider


class _StubProvider(BaseProvider):
    def __init__(self, name: str, result: ProviderResult | None = None, *, configured: bool = True, boom: bool = False):
        super().__init__(AppConfig())
        self.name = name
        self.display_name = name.title()
        self.docs_url = "https://example.invalid"
        self.required_env_vars = (f"{name.upper()}_KEY",)
        self._result = result
        self._configured = configured
        self._boom = boom

    def missing_credentials(self) -> list[str]:
        return [] if self._configured else list(self.required_env_vars)

    def search(self, query: str, max_results: int, *, stop_event=None) -> ProviderResult:
        if self._boom:
            raise RuntimeError("boom secret-token-value")
        assert self._result is not None
        return self._result


def test_collector_isolates_provider_failures_and_exports(tmp_path: Path) -> None:
    scope = ScopeFilter.from_dict({"cidrs": ["203.0.113.0/24"]})
    out_txt = tmp_path / "results" / "ips.txt"

    failing = _StubProvider("broken", boom=True)
    unconfigured = _StubProvider("missing", configured=False)
    working = _StubProvider(
        "shodan",
        result=ProviderResult(
            provider="shodan",
            display_name="Shodan",
            query='http.html:"WordPress"',
            total_results=2,
            records=[
                AssetRecord(ip="203.0.113.10", provider="shodan"),
                AssetRecord(ip="192.0.2.99", provider="shodan"),
            ],
            facet_entries=[FacetEntry(ip="203.0.113.10", count=4)],
        ),
    )

    summary = run_collection(
        providers=[
            (failing, "q1"),
            (unconfigured, "q2"),
            (working, 'http.html:"WordPress"'),
        ],
        scope=scope,
        scope_path="scope.json",
        max_results=10,
        output_txt=out_txt,
        secrets_to_redact=("secret-token-value",),
    )

    assert out_txt.read_text(encoding="utf-8") == "203.0.113.10\n"
    assert summary.total_unique_ips == 1
    assert summary.total_out_of_scope_unique_ips == 1
    assert len(summary.errors) == 2

    log_text = (tmp_path / "results" / "errors.log").read_text(encoding="utf-8")
    assert "secret-token-value" not in log_text
    assert "[REDACTED]" in log_text


def test_cli_providers_command_does_not_leak_keys(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("SHODAN_API_KEY=do-not-print-this-key\n", encoding="utf-8")
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    monkeypatch.delenv("FOFA_KEY", raising=False)
    monkeypatch.delenv("CENSYS_API_ID", raising=False)
    monkeypatch.delenv("CENSYS_API_SECRET", raising=False)
    monkeypatch.delenv("CENSYS_API_TOKEN", raising=False)
    monkeypatch.delenv("ZOOMEYE_API_KEY", raising=False)

    code = cli.main(["--env-file", str(env_file), "providers"])
    out = capsys.readouterr().out

    assert code == 0
    assert "Shodan (shodan)" in out
    assert "CONFIGURED" in out
    assert "NOT CONFIGURED" in out
    assert "do-not-print-this-key" not in out


def test_cli_collect_requires_authorization_in_non_interactive_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps({"cidrs": ["203.0.113.0/24"]}), encoding="utf-8")
    monkeypatch.setenv("SHODAN_API_KEY", "dummy-key")
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)

    code = cli.main(
        [
            "collect",
            "--provider",
            "shodan",
            "--query",
            'http.html:"WordPress"',
            "--scope",
            str(scope_file),
            "--output",
            str(tmp_path / "ips.txt"),
        ]
    )
    err = capsys.readouterr().err

    assert code == 2
    assert "--authorized" in err
    assert not (tmp_path / "ips.txt").exists()


def test_cli_collect_end_to_end_with_mocked_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps({"cidrs": ["203.0.113.0/24"]}), encoding="utf-8")
    out_txt = tmp_path / "results" / "ips.txt"

    stub = _StubProvider(
        "shodan",
        result=ProviderResult(
            provider="shodan",
            display_name="Shodan",
            query='http.html:"WordPress"',
            total_results=5,
            records=[
                AssetRecord(ip="203.0.113.20", provider="shodan"),
                AssetRecord(ip="203.0.113.5", provider="shodan"),
                AssetRecord(ip="198.51.100.1", provider="shodan"),
            ],
            facet_entries=[
                FacetEntry(ip="203.0.113.20", count=9),
                FacetEntry(ip="203.0.113.5", count=2),
            ],
        ),
    )

    monkeypatch.setattr(cli, "build_providers", lambda _cfg: {"shodan": stub})

    code = cli.main(
        [
            "collect",
            "--provider",
            "shodan",
            "--query",
            'http.html:"WordPress"',
            "--scope",
            str(scope_file),
            "--output",
            str(out_txt),
            "--authorized",
        ]
    )
    stdout = capsys.readouterr().out

    assert code == 0
    assert out_txt.read_text(encoding="utf-8") == "203.0.113.5\n203.0.113.20\n"
    assert "Top Matching IPs:" in stdout
    assert "203.0.113.20             9" in stdout
    assert "Out-of-Scope   : 1" in stdout


def test_cli_collect_append_prevents_duplicate_ips_across_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps({"cidrs": ["203.0.113.0/24"]}), encoding="utf-8")
    out_txt = tmp_path / "results" / "ips.txt"

    run1_stub = _StubProvider(
        "shodan",
        result=ProviderResult(
            provider="shodan",
            display_name="Shodan",
            query='http.html:"WordPress"',
            total_results=2,
            records=[
                AssetRecord(ip="203.0.113.10", provider="shodan"),
                AssetRecord(ip="203.0.113.2", provider="shodan"),
            ],
        ),
    )
    run2_stub = _StubProvider(
        "fofa",
        result=ProviderResult(
            provider="fofa",
            display_name="FOFA",
            query='body="WordPress"',
            total_results=3,
            records=[
                AssetRecord(ip="::ffff:203.0.113.10", provider="fofa"),
                AssetRecord(ip="203.0.113.2", provider="fofa"),
                AssetRecord(ip="203.0.113.30", provider="fofa"),
            ],
        ),
    )

    monkeypatch.setattr(cli, "build_providers", lambda _cfg: {"shodan": run1_stub, "fofa": run2_stub})

    assert (
        cli.main(
            [
                "collect",
                "--provider",
                "shodan",
                "--query",
                'http.html:"WordPress"',
                "--scope",
                str(scope_file),
                "--output",
                str(out_txt),
                "--authorized",
            ]
        )
        == 0
    )
    assert (
        cli.main(
            [
                "collect",
                "--provider",
                "fofa",
                "--query",
                'body="WordPress"',
                "--scope",
                str(scope_file),
                "--output",
                str(out_txt),
                "--append",
                "--authorized",
            ]
        )
        == 0
    )

    lines = out_txt.read_text(encoding="utf-8").splitlines()
    assert lines == ["203.0.113.2", "203.0.113.10", "203.0.113.30"]
    assert len(lines) == len(set(lines))


def test_cli_collect_without_scope_keeps_all_valid_ips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out_txt = tmp_path / "results" / "ips.txt"
    stub = _StubProvider(
        "shodan",
        result=ProviderResult(
            provider="shodan",
            display_name="Shodan",
            query='http.html:"WordPress"',
            total_results=2,
            records=[
                AssetRecord(ip="203.0.113.10", provider="shodan"),
                AssetRecord(ip="192.0.2.50", provider="shodan"),
            ],
        ),
    )
    monkeypatch.setattr(cli, "build_providers", lambda _cfg: {"shodan": stub})

    code = cli.main(
        [
            "collect",
            "--provider",
            "shodan",
            "--query",
            'http.html:"WordPress"',
            "--output",
            str(out_txt),
            "--authorized",
        ]
    )
    stdout = capsys.readouterr().out

    assert code == 0
    assert out_txt.read_text(encoding="utf-8") == "192.0.2.50\n203.0.113.10\n"
    assert "Unscoped (no --scope filter)" in stdout
    assert "I N V E N T O R Y" in stdout

    summary_json = json.loads((tmp_path / "results" / "summary.json").read_text(encoding="utf-8"))
    assert summary_json["scope_path"] is None
    assert summary_json["scope"] == {"mode": "unscoped"}


def test_cli_no_banner_and_json_clean(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--no-banner", "providers"]) == 0
    out = capsys.readouterr().out
    assert "I N V E N T O R Y" not in out

    assert cli.main(["queries", "--shodan", "--category", "tls", "--json"]) == 0
    json_out = capsys.readouterr().out
    parsed = json.loads(json_out)
    assert "shodan" in parsed


def test_cli_credential_flags_override_env_and_never_leak(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    for var in (
        "SHODAN_API_KEY",
        "FOFA_KEY",
        "FOFA_EMAIL",
        "CENSYS_API_ID",
        "CENSYS_API_SECRET",
        "CENSYS_API_TOKEN",
        "CENSYS_ORG_ID",
        "ZOOMEYE_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)

    shodan_secret = "cli-shodan-super-secret-98765"
    fofa_secret = "cli-fofa-super-secret-54321"
    zoomeye_secret = "cli-zoomeye-super-secret-11111"
    censys_token = "cli-censys-pat-secret-22222"

    code = cli.main(
        [
            "providers",
            "--shodan-key",
            shodan_secret,
            "--fofa-key",
            fofa_secret,
            "--fofa-email",
            "user@example.com",
            "--censys-token",
            censys_token,
            "--censys-org-id",
            "org-1",
            "--zoomeye-key",
            zoomeye_secret,
        ]
    )
    out = capsys.readouterr().out

    assert code == 0
    assert out.count("Status        : CONFIGURED") == 4
    assert "v3 Platform API" in out
    assert "key + email" in out
    for secret in (shodan_secret, fofa_secret, censys_token, zoomeye_secret):
        assert secret not in out

    # Also verify collect passes CLI key into provider config and redacts it from logs.
    captured: dict[str, str | None] = {}

    def fake_build_providers(cfg: AppConfig):
        captured["shodan_api_key"] = cfg.shodan_api_key
        return {
            "shodan": _StubProvider(
                "shodan",
                result=ProviderResult(
                    provider="shodan",
                    display_name="Shodan",
                    query='http.html:"WordPress"',
                    total_results=1,
                    records=[AssetRecord(ip="203.0.113.10", provider="shodan")],
                    errors=[f"Auth failed with {shodan_secret}"],
                ),
            )
        }

    monkeypatch.setattr(cli, "build_providers", fake_build_providers)
    out_txt = tmp_path / "results" / "ips.txt"
    code = cli.main(
        [
            "collect",
            "--provider",
            "shodan",
            "--shodan-key",
            shodan_secret,
            "--query",
            'http.html:"WordPress"',
            "--output",
            str(out_txt),
            "--authorized",
        ]
    )
    stdout = capsys.readouterr().out
    err_log = (tmp_path / "results" / "errors.log").read_text(encoding="utf-8")

    assert code == 0
    assert captured["shodan_api_key"] == shodan_secret
    assert shodan_secret not in stdout
    assert shodan_secret not in err_log
    assert "[REDACTED]" in err_log

