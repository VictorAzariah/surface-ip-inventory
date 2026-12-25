"""Unit and CLI tests for core.query_catalog and `main.py queries`."""

from __future__ import annotations

import json

import pytest

from surface_ip_inventory import cli
from surface_ip_inventory.core.query_catalog import (
    catalogs_to_dict,
    filter_catalog,
    format_query_catalog,
    get_catalog,
    list_categories,
)


def test_get_catalog_shodan_and_fofa() -> None:
    shodan = get_catalog("shodan")
    fofa = get_catalog("fofa")

    assert shodan.provider == "shodan"
    assert fofa.provider == "fofa"
    assert "http" in list_categories([shodan])
    assert "tls" in list_categories([shodan])
    assert "operators" in list_categories([fofa])
    assert "http" in list_categories([fofa])

    with pytest.raises(ValueError):
        get_catalog("unknown")


def test_filter_catalog_by_category_and_keyword() -> None:
    shodan = get_catalog("shodan")
    tls_only = filter_catalog(shodan, category="tls")
    assert [cat.key for cat in tls_only.categories] == ["tls"]

    wp = filter_catalog(shodan, search="wordpress")
    assert wp.categories
    assert all(
        "wordpress" in entry.syntax.lower()
        or "wordpress" in entry.description.lower()
        or "wordpress" in entry.example.lower()
        for cat in wp.categories
        for entry in cat.entries
    )

    rendered = format_query_catalog([tls_only])
    assert "Shodan Query Reference" in rendered
    assert "ssl.cert.subject.cn" in rendered

    as_dict = catalogs_to_dict([tls_only])
    assert "shodan" in as_dict
    assert "tls" in as_dict["shodan"]["categories"]


def test_cli_queries_shodan_only(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(["queries", "--shodan"])
    out = capsys.readouterr().out

    assert code == 0
    assert "Shodan Query Reference" in out
    assert "http.html" in out
    assert "FOFA Query Reference" not in out


def test_cli_queries_fofa_only(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(["queries", "--fofa"])
    out = capsys.readouterr().out

    assert code == 0
    assert "FOFA Query Reference" in out
    assert "qbase64" in out
    assert 'body="WordPress"' in out
    assert "Shodan Query Reference" not in out


def test_cli_queries_all_json_and_filters(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(["queries", "--all", "--category", "tls", "--json"])
    out = capsys.readouterr().out

    assert code == 0
    data = json.loads(out)
    assert set(data.keys()) == {"shodan", "fofa"}
    assert list(data["shodan"]["categories"].keys()) == ["tls"]
    assert list(data["fofa"]["categories"].keys()) == ["tls"]


def test_cli_queries_list_categories(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(["queries", "--fofa", "--list-categories"])
    out = capsys.readouterr().out

    assert code == 0
    assert "operators" in out
    assert "combinations" in out


def test_cli_queries_requires_provider_flag(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(["queries"])
    err = capsys.readouterr().err

    assert code == 2
    assert "--shodan" in err and "--fofa" in err


def test_cli_queries_rejects_unknown_category(capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(["queries", "--shodan", "--category", "nonexistent"])
    err = capsys.readouterr().err

    assert code == 2
    assert "Unknown category" in err
