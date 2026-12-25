"""Unit tests for surface_ip_inventory.banner (plain ASCII and ANSI color modes)."""

from __future__ import annotations

import pytest

from surface_ip_inventory import __version__
from surface_ip_inventory.banner import render_banner, supports_color


def test_render_banner_plain_is_pure_ascii_and_compact() -> None:
    banner = render_banner(color=False)
    assert banner.isascii()
    assert "\033[" not in banner
    assert f"v{__version__}" in banner
    assert "I N V E N T O R Y" in banner
    assert "URLScan" in banner
    assert "HackerTarget" in banner
    assert all(len(line) <= 78 for line in banner.splitlines())

    no_rule = render_banner(include_rule=False, color=False)
    assert "==" not in no_rule
    assert f"v{__version__}" in no_rule


def test_render_banner_color_emits_ansi_codes() -> None:
    banner = render_banner(color=True)
    assert "\033[" in banner
    assert "\033[0m" in banner
    assert f"v{__version__}" in banner
    assert "I N V E N T O R Y" in banner


def test_supports_color_respects_env_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert supports_color() is False

    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert supports_color() is True
