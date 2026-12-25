"""Abstract base adapter and shared retry/timeout HTTP helpers for providers."""

from __future__ import annotations

import logging
import random
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Any

import httpx

from surface_ip_inventory import __version__
from surface_ip_inventory.config import AppConfig, redact_secrets
from surface_ip_inventory.core.models import ProviderResult

RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
MAX_RETRY_AFTER_SECONDS = 60.0


class ProviderAPIError(RuntimeError):
    """Raised when an official provider API returns an error or unreachable response."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class BaseProvider(ABC):
    """Abstract base class for internet asset-search API adapters."""

    name: str = ""
    display_name: str = ""
    docs_url: str = ""
    required_env_vars: tuple[str, ...] = ()
    optional_env_vars: tuple[str, ...] = ()
    supports_facet_counts: bool = False
    is_free_no_key: bool = False
    page_delay_seconds: float = 0.5

    def __init__(
        self,
        config: AppConfig,
        *,
        client: httpx.Client | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self._injected_client = client
        self._sleep_fn = sleep_fn
        self.logger = logging.getLogger(f"providers.{self.name}")

    @abstractmethod
    def missing_credentials(self) -> list[str]:
        """Return environment variable names required to authenticate this provider."""

    def is_configured(self) -> bool:
        """Return True if all required credentials are available."""
        return not self.missing_credentials()

    def auth_mode_label(self) -> str:
        """Return a safe description of the active authentication mode."""
        return "configured" if self.is_configured() else "missing credentials"

    @abstractmethod
    def search(
        self,
        query: str,
        max_results: int,
        *,
        stop_event: threading.Event | None = None,
    ) -> ProviderResult:
        """Execute a search query against the provider's official API."""

    def _safe(self, text: str) -> str:
        return redact_secrets(text, self.config.secret_values())

    def _build_client(self) -> tuple[httpx.Client, bool]:
        if self._injected_client is not None:
            return self._injected_client, False
        timeout = httpx.Timeout(self.config.request_timeout, connect=min(10.0, self.config.request_timeout))
        headers = {"User-Agent": f"surface-ip-inventory/{__version__} (authorized-osint-inventory)"}
        return httpx.Client(timeout=timeout, headers=headers, follow_redirects=False), True

    def _wait(self, seconds: float, stop_event: threading.Event | None = None) -> bool:
        """Sleep up to `seconds`, returning False if interrupted by stop_event."""
        if seconds <= 0:
            return not (stop_event and stop_event.is_set())
        if stop_event is not None:
            return not stop_event.wait(seconds)
        self._sleep_fn(seconds)
        return True

    def _retry_delay(self, attempt: int, retry_after: str | None) -> float:
        if retry_after:
            try:
                parsed = float(retry_after.strip())
                if parsed >= 0:
                    return min(parsed, MAX_RETRY_AFTER_SECONDS)
            except ValueError:
                pass
        base = min(2.0 ** attempt, 30.0)
        jitter = random.uniform(0.0, 0.4)
        return min(base + jitter, MAX_RETRY_AFTER_SECONDS)

    def _request_json(
        self,
        client: httpx.Client,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        auth: tuple[str, str] | None = None,
        stop_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Perform an HTTP request returning a JSON object with retries and backoff."""
        max_attempts = max(self.config.max_retries, 0) + 1
        last_error: str | None = None
        last_status: int | None = None

        for attempt in range(max_attempts):
            if stop_event and stop_event.is_set():
                raise KeyboardInterrupt

            try:
                response = client.request(
                    method,
                    url,
                    params=params,
                    headers=headers,
                    json=json_body,
                    auth=auth,
                )
            except httpx.TimeoutException as exc:
                last_error = f"Request timed out after {self.config.request_timeout}s ({exc.__class__.__name__})"
                last_status = None
                if attempt + 1 < max_attempts:
                    delay = self._retry_delay(attempt, None)
                    self.logger.warning(
                        "[%s] %s; retrying in %.1fs (attempt %d/%d)",
                        self.name,
                        last_error,
                        delay,
                        attempt + 1,
                        max_attempts,
                    )
                    if not self._wait(delay, stop_event):
                        raise KeyboardInterrupt
                    continue
                raise ProviderAPIError(self._safe(last_error)) from exc
            except httpx.TransportError as exc:
                last_error = f"Network error: {self._safe(str(exc))}"
                last_status = None
                if attempt + 1 < max_attempts:
                    delay = self._retry_delay(attempt, None)
                    self.logger.warning(
                        "[%s] %s; retrying in %.1fs (attempt %d/%d)",
                        self.name,
                        last_error,
                        delay,
                        attempt + 1,
                        max_attempts,
                    )
                    if not self._wait(delay, stop_event):
                        raise KeyboardInterrupt
                    continue
                raise ProviderAPIError(self._safe(last_error)) from exc

            last_status = response.status_code
            if response.status_code in RETRYABLE_STATUS_CODES and attempt + 1 < max_attempts:
                delay = self._retry_delay(attempt, response.headers.get("Retry-After"))
                self.logger.warning(
                    "[%s] HTTP %d received; retrying in %.1fs (attempt %d/%d)",
                    self.name,
                    response.status_code,
                    delay,
                    attempt + 1,
                    max_attempts,
                )
                if not self._wait(delay, stop_event):
                    raise KeyboardInterrupt
                continue

            if response.status_code >= 400:
                detail = _extract_error_detail(response)
                message = self._safe(f"HTTP {response.status_code}: {detail}")
                raise ProviderAPIError(message, status_code=response.status_code)

            try:
                payload = response.json()
            except ValueError as exc:
                raise ProviderAPIError(
                    self._safe(f"Malformed JSON response from {self.display_name}: {exc}"),
                    status_code=response.status_code,
                ) from exc

            if not isinstance(payload, dict):
                raise ProviderAPIError(
                    f"Unexpected response format from {self.display_name}: expected JSON object.",
                    status_code=response.status_code,
                )
            return payload

        raise ProviderAPIError(
            self._safe(last_error or f"Request failed for {self.display_name}"),
            status_code=last_status,
        )


def _extract_error_detail(response: httpx.Response) -> str:
    try:
        data = response.json()
    except ValueError:
        text = response.text.strip()
        return text[:200] if text else response.reason_phrase or "request failed"

    if isinstance(data, dict):
        for key in ("error", "errmsg", "message", "detail", "title"):
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()[:240]
        if data.get("error") is True and isinstance(data.get("errmsg"), str):
            return data["errmsg"].strip()[:240]
    return response.reason_phrase or "request failed"
