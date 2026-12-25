"""Provider adapter registry."""

from __future__ import annotations

from surface_ip_inventory.config import AppConfig
from surface_ip_inventory.providers.base import BaseProvider
from surface_ip_inventory.providers.censys import CensysProvider
from surface_ip_inventory.providers.fofa import FofaProvider
from surface_ip_inventory.providers.hackertarget import HackerTargetProvider
from surface_ip_inventory.providers.shodan import ShodanProvider
from surface_ip_inventory.providers.urlscan import UrlscanProvider
from surface_ip_inventory.providers.zoomeye import ZoomEyeProvider

KEYED_PROVIDERS: tuple[str, ...] = ("shodan", "fofa", "censys", "zoomeye")
FREE_PROVIDERS: tuple[str, ...] = ("urlscan", "hackertarget")
PROVIDER_ORDER: tuple[str, ...] = KEYED_PROVIDERS + FREE_PROVIDERS


def build_providers(config: AppConfig) -> dict[str, BaseProvider]:
    """Instantiate all supported provider adapters using loaded AppConfig."""
    return {
        "shodan": ShodanProvider(config),
        "fofa": FofaProvider(config),
        "censys": CensysProvider(config),
        "zoomeye": ZoomEyeProvider(config),
        "urlscan": UrlscanProvider(config),
        "hackertarget": HackerTargetProvider(config),
    }


__all__ = [
    "FREE_PROVIDERS",
    "KEYED_PROVIDERS",
    "PROVIDER_ORDER",
    "BaseProvider",
    "CensysProvider",
    "FofaProvider",
    "HackerTargetProvider",
    "ShodanProvider",
    "UrlscanProvider",
    "ZoomEyeProvider",
    "build_providers",
]
