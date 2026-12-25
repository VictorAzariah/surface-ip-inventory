"""Colorful, terminal-safe ASCII art banner for surface-ip-inventory."""

from __future__ import annotations

import os
import sys
from typing import TextIO

from surface_ip_inventory import __version__

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM_CYAN = "\033[36m"
_BRIGHT_GREEN = "\033[1;92m"
_BRIGHT_YELLOW = "\033[1;93m"
_BRIGHT_WHITE = "\033[1;97m"
_BRIGHT_MAGENTA = "\033[1;95m"

# Smooth 16-color gradient (works on Kali Linux, Windows Terminal, PowerShell, CMD, SSH).
_GRADIENT_CODES = (
    "\033[1;96m",  # bright cyan
    "\033[1;36m",  # cyan
    "\033[1;94m",  # bright blue
    "\033[1;95m",  # bright magenta
    "\033[1;35m",  # magenta
)

_RULE_PLAIN = "  " + "=" * 68

_ASCII_LINES = (
    r"     ____              __                  ___ ____",
    r"    / ___| _   _ _ __ / _| __ _  ___ ___  |_ _|  _ \ ",
    r"    \___ \| | | | '__| |_ / _` |/ __/ _ \  | || |_) |",
    r"     ___) | |_| | |  |  _| (_| | (_|  __/  | ||  __/",
    r"    |____/ \__,_|_|  |_|  \__,_|\___\___| |___|_|",
)

_INVENTORY_LABEL = "    I N V E N T O R Y"
_TAGLINE_TEXT = f"External Attack-Surface OSINT Collector  |  v{__version__}"
_PROVIDERS_TEXT = "Shodan * FOFA * Censys * ZoomEye * URLScan * crt.sh * +Free"


def _enable_windows_ansi() -> bool:
    if sys.platform != "win32":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)) == 0:
            return False
        enable_vt = 0x0004  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        if mode.value & enable_vt:
            return True
        return kernel32.SetConsoleMode(handle, mode.value | enable_vt) != 0
    except Exception:
        return False


def supports_color(stream: TextIO | None = None) -> bool:
    """Return True when ANSI colors should be emitted for the target stream."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    target = stream if stream is not None else sys.stdout
    if not hasattr(target, "isatty") or not target.isatty():
        return False
    return _enable_windows_ansi()


def render_banner(
    *,
    include_rule: bool = True,
    color: bool | None = None,
    stream: TextIO | None = None,
) -> str:
    """Return a colorful (when supported) or pure-ASCII banner."""
    use_color = supports_color(stream) if color is None else color

    if not use_color:
        art_lines = [
            *_ASCII_LINES[:-1],
            f"{_ASCII_LINES[-1]}{_INVENTORY_LABEL}",
            "",
            f"      [>] {_TAGLINE_TEXT}",
            f"      [*] {_PROVIDERS_TEXT}",
        ]
        if include_rule:
            return "\n".join([_RULE_PLAIN, *art_lines, _RULE_PLAIN])
        return "\n".join(art_lines)

    colored_logo: list[str] = []
    for idx, line in enumerate(_ASCII_LINES):
        code = _GRADIENT_CODES[idx % len(_GRADIENT_CODES)]
        if idx == len(_ASCII_LINES) - 1:
            colored_logo.append(
                f"{code}{line}{_RESET}{_BRIGHT_WHITE}{_INVENTORY_LABEL}{_RESET}"
            )
        else:
            colored_logo.append(f"{code}{line}{_RESET}")

    tagline = (
        f"      {_BRIGHT_GREEN}[>]{_RESET} "
        f"{_BRIGHT_WHITE}External Attack-Surface OSINT Collector{_RESET}"
        f"  {_DIM_CYAN}|{_RESET}  "
        f"{_BRIGHT_YELLOW}v{__version__}{_RESET}"
    )
    providers = (
        f"      {_BRIGHT_MAGENTA}[*]{_RESET} "
        f"{_DIM_CYAN}Shodan {_BRIGHT_YELLOW}*{_DIM_CYAN} FOFA {_BRIGHT_YELLOW}*{_DIM_CYAN} "
        f"Censys {_BRIGHT_YELLOW}*{_DIM_CYAN} ZoomEye {_BRIGHT_YELLOW}*{_DIM_CYAN} "
        f"URLScan {_BRIGHT_YELLOW}*{_DIM_CYAN} crt.sh {_BRIGHT_YELLOW}*{_DIM_CYAN} +Free{_RESET}"
    )
    rule = f"{_DIM_CYAN}{_RULE_PLAIN}{_RESET}"

    art_lines = [*colored_logo, "", tagline, providers]
    if include_rule:
        return "\n".join([rule, *art_lines, rule])
    return "\n".join(art_lines)
