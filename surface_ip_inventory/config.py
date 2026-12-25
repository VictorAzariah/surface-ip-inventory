"""Configuration loading and credential redaction helpers."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

DEFAULT_OUTPUT_DIR = Path("results")
DEFAULT_OUTPUT_TXT = DEFAULT_OUTPUT_DIR / "ips.txt"
DEFAULT_REQUEST_TIMEOUT = 20.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_MAX_RESULTS = 100

PROVIDER_QUERY_ENV_VARS: dict[str, str] = {
    "shodan": "SHODAN_QUERY",
    "fofa": "FOFA_QUERY",
    "censys": "CENSYS_QUERY",
    "zoomeye": "ZOOMEYE_QUERY",
    "urlscan": "URLSCAN_QUERY",
    "hackertarget": "HACKERTARGET_QUERY",
    "crtsh": "CRTSH_QUERY",
    "certspotter": "CERTSPOTTER_QUERY",
    "searxng": "SEARXNG_QUERY",
}

_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)\b(key|api_key|apikey|token|access_token|secret|password)=([^&\s\"']+)"
)
_SENSITIVE_HEADER_RE = re.compile(
    r"(?i)\b(authorization|api-key|x-api-key)\s*:\s*(?:bearer\s+|basic\s+)?([^\s,;\"']+)"
)


def _clean_env(name: str) -> str | None:
    value = os.getenv(name)
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _parse_float(name: str, default: float, minimum: float = 0.1) -> float:
    raw = _clean_env(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return max(value, minimum)


def _parse_int(name: str, default: int, minimum: int = 0) -> int:
    raw = _clean_env(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(value, minimum)


@dataclass(frozen=True)
class AppConfig:
    """Application settings loaded from environment variables."""

    shodan_api_key: str | None = None
    fofa_email: str | None = None
    fofa_key: str | None = None
    censys_api_id: str | None = None
    censys_api_secret: str | None = None
    censys_api_token: str | None = None
    censys_org_id: str | None = None
    zoomeye_api_key: str | None = None
    urlscan_api_key: str | None = None
    searxng_url: str | None = None
    default_queries: dict[str, str] = field(default_factory=dict)
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT
    max_retries: int = DEFAULT_MAX_RETRIES
    default_max_results: int = DEFAULT_MAX_RESULTS
    output_dir: Path = DEFAULT_OUTPUT_DIR

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> AppConfig:
        """Load configuration from `.env` (if present) and process environment."""
        load_dotenv(dotenv_path=env_file, override=False)

        queries: dict[str, str] = {}
        for provider, env_name in PROVIDER_QUERY_ENV_VARS.items():
            value = _clean_env(env_name)
            if value:
                queries[provider] = value

        return cls(
            shodan_api_key=_clean_env("SHODAN_API_KEY"),
            fofa_email=_clean_env("FOFA_EMAIL"),
            fofa_key=_clean_env("FOFA_KEY"),
            censys_api_id=_clean_env("CENSYS_API_ID"),
            censys_api_secret=_clean_env("CENSYS_API_SECRET"),
            censys_api_token=_clean_env("CENSYS_API_TOKEN"),
            censys_org_id=_clean_env("CENSYS_ORG_ID"),
            zoomeye_api_key=_clean_env("ZOOMEYE_API_KEY"),
            urlscan_api_key=_clean_env("URLSCAN_API_KEY"),
            searxng_url=_clean_env("SEARXNG_URL"),
            default_queries=queries,
            request_timeout=_parse_float("REQUEST_TIMEOUT", DEFAULT_REQUEST_TIMEOUT, 1.0),
            max_retries=_parse_int("MAX_RETRIES", DEFAULT_MAX_RETRIES, 0),
            default_max_results=_parse_int("DEFAULT_MAX_RESULTS", DEFAULT_MAX_RESULTS, 1),
        )

    def secret_values(self) -> tuple[str, ...]:
        """Return all configured credential values for log redaction."""
        candidates = (
            self.shodan_api_key,
            self.fofa_key,
            self.censys_api_id,
            self.censys_api_secret,
            self.censys_api_token,
            self.zoomeye_api_key,
            self.urlscan_api_key,
        )
        return tuple(value for value in candidates if value)


def redact_secrets(text: str, secrets: Iterable[str | None] = ()) -> str:
    """Redact known credential values and secret query/header tokens from text."""
    redacted = str(text)
    for secret in secrets:
        if secret and len(secret) >= 4:
            redacted = redacted.replace(secret, "[REDACTED]")
    redacted = _SENSITIVE_PARAM_RE.sub(r"\1=[REDACTED]", redacted)
    redacted = _SENSITIVE_HEADER_RE.sub(r"\1: [REDACTED]", redacted)
    return redacted


def credential_status_label(value: str | None) -> str:
    """Return a safe status string without exposing any portion of a credential."""
    return "configured" if value else "missing"
