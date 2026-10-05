"""Adapter interface (PROJECT_SPEC Section 13.2, ADR-006).

NEW THREAT INTEL SOURCE = a new subclass of `ThreatIntelAdapter` (or
`ExternalThreatIntelAdapter` if it leaves the system) + registration in `factory.py`.
No other file changes (NFR-05).
"""

from __future__ import annotations

import ipaddress
from abc import ABC, abstractmethod
from enum import IntEnum
from typing import Any, ClassVar

from threatnet_shared.enums import ProviderStatus
from threatnet_shared.schemas import ProviderResult


class Tier(IntEnum):
    """Order of the tiered enrichment policy (ADR-006)."""

    LOCAL = 0  # local sources: always, no cache, rate limit or circuit breaker
    PRIMARY = 1  # external, queried for every public IP with meaningful behaviour
    SECONDARY = 2  # external, queried only when the primary verdict is ambiguous


class ConfigError(RuntimeError):
    """Invalid adapter configuration; raised at startup, never while processing events."""


class ProviderError(Exception):
    """A lookup that did not produce a result.

    `counts_as_failure` feeds the circuit breaker: only availability problems (timeout,
    connection error, 5xx, 429) count, not e.g. a malformed response (Section 13.2).
    The message must never contain secrets (T-10).
    """

    def __init__(self, status: ProviderStatus, reason: str, *, counts_as_failure: bool) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.counts_as_failure = counts_as_failure


def is_public(ip: str) -> bool:
    """True only for globally routable addresses; anything unparsable counts as not public."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


class ThreatIntelAdapter(ABC):
    name: ClassVar[str]
    tier: ClassVar[Tier] = Tier.LOCAL
    # Whether the result says anything about maliciousness. Completeness (Section 10.3) is
    # computed over these providers only, so "none" means "no reputation data" (Section 13.3).
    provides_reputation: ClassVar[bool] = True
    cache_ttl_seconds: int = 0

    @abstractmethod
    async def lookup(self, ip: str) -> ProviderResult: ...

    def result(self, status: ProviderStatus, **data: Any) -> ProviderResult:
        return ProviderResult(provider=self.name, status=status, data=data)

    def is_negative(self, result: ProviderResult) -> bool:
        """A "no record" answer; cached with the shorter negative TTL."""
        return False


class ExternalThreatIntelAdapter(ThreatIntelAdapter):
    """A source on the internet. Non-public IPs never reach `_query` (FR-06, Rule 5)."""

    tier: ClassVar[Tier] = Tier.PRIMARY
    # Defaults for the provider's free plan; policy.yaml > enrichment overrides them.
    default_cache_ttl_seconds: ClassVar[int]
    default_rate_limits: ClassVar[dict[str, int]]  # {"per_minute": n} and/or {"per_day": n}

    async def lookup(self, ip: str) -> ProviderResult:
        if not is_public(ip):
            return self.result(ProviderStatus.NOT_APPLICABLE, reason="private_ip")
        return await self._query(ip)

    @abstractmethod
    async def _query(self, ip: str) -> ProviderResult:
        """Only called with public IPs. Raises `ProviderError` when there is no result."""
