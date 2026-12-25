"""Provider adapter registry."""

from __future__ import annotations

from surface_ip_inventory.config import AppConfig
from surface_ip_inventory.providers.base import BaseProvider
from surface_ip_inventory.providers.censys import CensysProvider
from surface_ip_inventory.providers.fofa import FofaProvider
from surface_ip_inventory.providers.shodan import ShodanProvider
from surface_ip_inventory.providers.zoomeye import ZoomEyeProvider

PROVIDER_ORDER: tuple[str, ...] = ("shodan", "fofa", "censys", "zoomeye")


def build_providers(config: AppConfig) -> dict[str, BaseProvider]:
    """Instantiate all supported provider adapters using loaded AppConfig."""
    return {
        "shodan": ShodanProvider(config),
        "fofa": FofaProvider(config),
        "censys": CensysProvider(config),
        "zoomeye": ZoomEyeProvider(config),
    }


__all__ = [
    "PROVIDER_ORDER",
    "BaseProvider",
    "CensysProvider",
    "FofaProvider",
    "ShodanProvider",
    "ZoomEyeProvider",
    "build_providers",
]
