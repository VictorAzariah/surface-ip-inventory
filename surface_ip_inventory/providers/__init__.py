"""Provider adapter registry."""

from __future__ import annotations

from surface_ip_inventory.config import AppConfig
from surface_ip_inventory.providers.base import BaseProvider
from surface_ip_inventory.providers.censys import CensysProvider
from surface_ip_inventory.providers.certspotter import CertSpotterProvider
from surface_ip_inventory.providers.crtsh import CrtshProvider
from surface_ip_inventory.providers.fofa import FofaProvider
from surface_ip_inventory.providers.hackertarget import HackerTargetProvider
from surface_ip_inventory.providers.searxng import SearxngProvider
from surface_ip_inventory.providers.shodan import ShodanProvider
from surface_ip_inventory.providers.urlscan import UrlscanProvider
from surface_ip_inventory.providers.zoomeye import ZoomEyeProvider

KEYED_PROVIDERS: tuple[str, ...] = ("shodan", "fofa", "censys", "zoomeye")
FREE_PROVIDERS: tuple[str, ...] = ("urlscan", "hackertarget", "crtsh", "certspotter")
FREE_DOMAIN_PROVIDERS: tuple[str, ...] = ("hackertarget", "crtsh", "certspotter")
OPTIONAL_DORK_PROVIDERS: tuple[str, ...] = ("searxng",)
PROVIDER_ORDER: tuple[str, ...] = KEYED_PROVIDERS + FREE_PROVIDERS + OPTIONAL_DORK_PROVIDERS


def build_providers(config: AppConfig, *, resolve_dns: bool = True) -> dict[str, BaseProvider]:
    """Instantiate all supported provider adapters using loaded AppConfig."""
    return {
        "shodan": ShodanProvider(config),
        "fofa": FofaProvider(config),
        "censys": CensysProvider(config),
        "zoomeye": ZoomEyeProvider(config),
        "urlscan": UrlscanProvider(config),
        "hackertarget": HackerTargetProvider(config),
        "crtsh": CrtshProvider(config, resolve_dns=resolve_dns),
        "certspotter": CertSpotterProvider(config, resolve_dns=resolve_dns),
        "searxng": SearxngProvider(config, resolve_dns=resolve_dns),
    }


__all__ = [
    "FREE_DOMAIN_PROVIDERS",
    "FREE_PROVIDERS",
    "KEYED_PROVIDERS",
    "OPTIONAL_DORK_PROVIDERS",
    "PROVIDER_ORDER",
    "BaseProvider",
    "CensysProvider",
    "CertSpotterProvider",
    "CrtshProvider",
    "FofaProvider",
    "HackerTargetProvider",
    "SearxngProvider",
    "ShodanProvider",
    "UrlscanProvider",
    "ZoomEyeProvider",
    "build_providers",
]
