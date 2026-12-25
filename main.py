"""Backwards-compatible entry point for `python main.py ...`."""

from surface_ip_inventory.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
