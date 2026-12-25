"""Unit tests for surface_ip_inventory.banner."""

from __future__ import annotations

from surface_ip_inventory import __version__
from surface_ip_inventory.banner import render_banner


def test_render_banner_is_pure_ascii_and_compact() -> None:
    banner = render_banner()
    assert banner.isascii()
    assert f"v{__version__}" in banner
    assert "I N V E N T O R Y" in banner
    assert all(len(line) <= 78 for line in banner.splitlines())

    no_rule = render_banner(include_rule=False)
    assert "==" not in no_rule
    assert f"v{__version__}" in no_rule
