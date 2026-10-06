"""Shared HTTP error mapping for external adapters (Section 13.2).

Circuit breaker failures: timeout, connection error, 5xx, 429. Other 4xx (bad key, bad request)
are errors too, but say nothing about availability. Messages carry the status code only, never
the request headers (T-10).
"""

from __future__ import annotations

from collections.abc import Awaitable

import httpx
from threatnet_shared.enums import ProviderStatus

from .base import ProviderError


async def send(request: Awaitable[httpx.Response]) -> httpx.Response:
    try:
        response = await request
    except httpx.TimeoutException as exc:
        raise ProviderError(ProviderStatus.ERROR, "timeout", counts_as_failure=True) from exc
    except httpx.TransportError as exc:
        raise ProviderError(
            ProviderStatus.ERROR, "connection_error", counts_as_failure=True
        ) from exc
    return response


def raise_for_status(response: httpx.Response) -> None:
    code = response.status_code
    if code == 429:
        raise ProviderError(ProviderStatus.RATE_LIMITED, "http_429", counts_as_failure=True)
    if code >= 500:
        raise ProviderError(ProviderStatus.ERROR, f"http_{code}", counts_as_failure=True)
    if code >= 400:
        raise ProviderError(ProviderStatus.ERROR, f"http_{code}", counts_as_failure=False)


def invalid(reason: str) -> ProviderError:
    """Response did not pass validation (T-04): never trusted, not an availability failure."""
    return ProviderError(
        ProviderStatus.ERROR, f"invalid_response:{reason}", counts_as_failure=False
    )
