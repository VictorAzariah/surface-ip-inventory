"""Provider adapter registry."""

from __future__ import annotations

from config import AppConfig
from providers.base import BaseProvider
from providers.censys import CensysProvider
from providers.fofa import FofaProvider
from providers.shodan import ShodanProvider
from providers.zoomeye import ZoomEyeProvider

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
