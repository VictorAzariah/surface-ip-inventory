"""Terminal-safe ASCII art banner for surface-ip-inventory."""

from __future__ import annotations

from surface_ip_inventory import __version__

_RULE = "  " + "=" * 68

_ASCII_LOGO = r"""     ____              __                  ___ ____
    / ___| _   _ _ __ / _| __ _  ___ ___  |_ _|  _ \
    \___ \| | | | '__| |_ / _` |/ __/ _ \  | || |_) |
     ___) | |_| | |  |  _| (_| | (_|  __/  | ||  __/
    |____/ \__,_|_|  |_|  \__,_|\___\___| |___|_|    I N V E N T O R Y"""


def render_banner(*, include_rule: bool = True) -> str:
    """Return a pure-ASCII banner compatible with Windows PowerShell and Linux terminals."""
    lines = [
        _ASCII_LOGO,
        "",
        f"      External Attack-Surface OSINT Collector  |  v{__version__}",
        "      Shodan  *  FOFA  *  Censys  *  ZoomEye",
    ]
    if include_rule:
        return "\n".join([_RULE, *lines, _RULE])
    return "\n".join(lines)
