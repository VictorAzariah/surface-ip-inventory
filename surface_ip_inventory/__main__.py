"""Allow execution via `python -m surface_ip_inventory`."""

from surface_ip_inventory.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
