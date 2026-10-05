"""Enrichment filter: tiered policy + cache-aside + circuit breaker + rate limiter.

PROJECT_SPEC Section 13.2, ADR-006. The pipeline never waits on a provider and never stops
because of one (NFR-07, Rule 6); non-public IPs never reach an external adapter (FR-06, Rule 5).

Per external call: cache -> circuit breaker -> rate limiter -> call (timeout) -> cache write.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from redis.exceptions import RedisError
from threatnet_shared.enums import Completeness, IPClass, ProviderStatus
from threatnet_shared.schemas import EnrichmentResult, ProviderResult

from ..pipeline import PipelineContext
from .adapters.base import (
    ConfigError,
    ExternalThreatIntelAdapter,
    ProviderError,
    ThreatIntelAdapter,
    Tier,
    is_public,
)
from .cache import ReputationCache
from .circuit_breaker import CircuitBreaker
from .rate_limiter import RateLimit, TokenBucketRateLimiter

log = logging.getLogger(__name__)

_AVAILABLE = {ProviderStatus.OK, ProviderStatus.CACHED}


class InternalHistory(Protocol):
    """Internal source (Section 13.2): Redis windows + PostgreSQL. Filled by the normalizer."""

    async def stats(self, ip: str) -> dict[str, Any]:
        """first_seen, events_10m, distinct_sensors_10m, previous_blocks (Section 10.3)."""

    async def event_types(self, ip: str) -> set[str]:
        """Event types of the IP in the behaviour window."""


@dataclass(frozen=True)
class EnrichmentPolicy:
    """policy.yaml > enrichment (Section 17.2)."""

    skip_external_for_event_types_only: frozenset[str]
    secondary_band: tuple[int, int]
    timeout_seconds: float
    negative_ttl_seconds: int
    rate_limits: Mapping[str, Mapping[str, int]]

    @classmethod
    def from_policy(cls, enrichment: Mapping[str, Any]) -> EnrichmentPolicy:
        low, high = enrichment["virustotal_when_abuseipdb_between"]
        return cls(
            skip_external_for_event_types_only=frozenset(
                enrichment["skip_external_for_event_types_only"]
            ),
            secondary_band=(int(low), int(high)),
            timeout_seconds=float(enrichment["timeout_seconds"]),
            negative_ttl_seconds=int(enrichment["cache_ttl_seconds"]["negative"]),
            rate_limits=enrichment.get("rate_limits", {}),
        )


def completeness(results: Iterable[tuple[ThreatIntelAdapter, ProviderResult]]) -> Completeness:
    """Over reputation providers only; `not_applicable` ones are ignored (ADR-006).

    `none` therefore means "no reputation data", which is what scoring needs (Section 13.3).
    """
    statuses = [
        r.status
        for a, r in results
        if a.provides_reputation and r.status != ProviderStatus.NOT_APPLICABLE
    ]
    available = [s for s in statuses if s in _AVAILABLE]
    if not available:
        return Completeness.NONE
    return Completeness.FULL if len(available) == len(statuses) else Completeness.PARTIAL


class Enricher:
    name = "enrich"

    def __init__(
        self,
        adapters: list[ThreatIntelAdapter],
        policy: EnrichmentPolicy,
        cache: ReputationCache,
        breaker: CircuitBreaker,
        limiter: TokenBucketRateLimiter,
        history: InternalHistory | None = None,
    ) -> None:
        self._adapters = adapters
        self._policy = policy
        self._cache = cache
        self._breaker = breaker
        self._limiter = limiter
        self._history = history
        self._limits: dict[str, list[RateLimit]] = {}
        for adapter in adapters:
            if isinstance(adapter, ExternalThreatIntelAdapter):
                spec = policy.rate_limits.get(adapter.name, adapter.default_rate_limits)
                try:
                    self._limits[adapter.name] = RateLimit.parse(spec)
                except ValueError as exc:
                    raise ConfigError(f"rate_limits.{adapter.name}: {exc}") from exc

    def _tier(self, tier: Tier) -> list[ThreatIntelAdapter]:
        return [a for a in self._adapters if a.tier == tier]

    async def process(self, ctx: PipelineContext) -> PipelineContext:
        event = ctx.event
        ip = event.src_ip
        internal, window_types = await self._internal(ip)
        event_types = window_types | {event.event_type}

        pairs = await self._run(self._tier(Tier.LOCAL), ip, self._local)
        externals = self._tier(Tier.PRIMARY) + self._tier(Tier.SECONDARY)

        if event.ip_class != IPClass.PUBLIC or not is_public(ip):
            pairs += [
                (a, a.result(ProviderStatus.NOT_APPLICABLE, reason="private_ip")) for a in externals
            ]
        elif event_types <= self._policy.skip_external_for_event_types_only:
            pairs += [
                (a, a.result(ProviderStatus.SKIPPED, reason="event_types_only")) for a in externals
            ]
        else:
            primary = await self._run(self._tier(Tier.PRIMARY), ip, self._external)
            pairs += primary
            secondary = self._tier(Tier.SECONDARY)
            if self._ambiguous(primary):
                pairs += await self._run(secondary, ip, self._external)
            else:
                pairs += [
                    (a, a.result(ProviderStatus.SKIPPED, reason="tiered_policy")) for a in secondary
                ]

        ctx.enrichment = EnrichmentResult(
            ip=ip,
            providers={a.name: r for a, r in pairs},
            internal=internal,
            completeness=completeness(pairs),
        )
        return ctx

    async def _internal(self, ip: str) -> tuple[dict[str, Any], set[str]]:
        if self._history is None:
            return {}, set()
        try:
            return await self._history.stats(ip), await self._history.event_types(ip)
        except Exception:  # noqa: BLE001 - history is best effort; the event is still enriched
            log.warning("internal history unavailable", extra={"extra_fields": {"ip": ip}})
            return {}, set()

    def _ambiguous(self, primary: list[tuple[ThreatIntelAdapter, ProviderResult]]) -> bool:
        """Secondary sources are asked only if no primary verdict is clear (ADR-006)."""
        low, high = self._policy.secondary_band
        scores: list[int] = [
            r.data["abuse_confidence"]
            for _, r in primary
            if r.status in _AVAILABLE and isinstance(r.data.get("abuse_confidence"), int)
        ]
        if not scores:
            return True
        return any(low <= s <= high for s in scores)

    @staticmethod
    async def _run(
        adapters: list[ThreatIntelAdapter], ip: str, call: Any
    ) -> list[tuple[ThreatIntelAdapter, ProviderResult]]:
        results = await asyncio.gather(*(call(a, ip) for a in adapters))
        return list(zip(adapters, results, strict=True))

    async def _local(self, adapter: ThreatIntelAdapter, ip: str) -> ProviderResult:
        try:
            return await asyncio.wait_for(adapter.lookup(ip), self._policy.timeout_seconds)
        except Exception as exc:  # noqa: BLE001 - a local source must not stop the pipeline
            return self._failed(adapter, "local_error", exc)

    async def _external(self, adapter: ThreatIntelAdapter, ip: str) -> ProviderResult:
        name = adapter.name
        try:
            cached = await self._cache.get(name, ip)
            if cached is not None:
                return cached
            if not await self._breaker.allow(name):
                return adapter.result(ProviderStatus.CIRCUIT_OPEN)
            acquired = await self._limiter.acquire(name, self._limits.get(name, []))
            if not acquired.allowed:
                return adapter.result(ProviderStatus.RATE_LIMITED, reason="local_quota")
        except RedisError:
            # Degraded mode (Section 21): no cache and no quota control -> no external calls.
            return adapter.result(ProviderStatus.SKIPPED, reason="degraded")

        try:
            result = await asyncio.wait_for(adapter.lookup(ip), self._policy.timeout_seconds)
        except ProviderError as exc:
            await self._record(name, success=not exc.counts_as_failure)
            return self._failed(adapter, exc.reason, exc, status=exc.status)
        except TimeoutError as exc:
            await self._record(name, success=False)
            return self._failed(adapter, "timeout", exc)
        # An adapter bug must not stop the pipeline (Rule 6).
        except Exception as exc:  # noqa: BLE001
            await self._record(name, success=False)
            return self._failed(adapter, "unexpected_error", exc)

        await self._record(name, success=True)
        if result.status == ProviderStatus.OK:
            ttl = (
                self._policy.negative_ttl_seconds
                if adapter.is_negative(result)
                else adapter.cache_ttl_seconds
            )
            try:
                await self._cache.set(result, ip, ttl)
            except RedisError:
                log.warning("cache write failed", extra={"extra_fields": {"provider": name}})
        return result

    async def _record(self, provider: str, *, success: bool) -> None:
        try:
            if success:
                await self._breaker.record_success(provider)
            else:
                await self._breaker.record_failure(provider)
        except RedisError:
            log.warning(
                "circuit breaker update failed", extra={"extra_fields": {"provider": provider}}
            )

    @staticmethod
    def _failed(
        adapter: ThreatIntelAdapter,
        reason: str,
        exc: BaseException,
        status: ProviderStatus = ProviderStatus.ERROR,
    ) -> ProviderResult:
        log.warning(
            "provider lookup failed",
            extra={
                "extra_fields": {
                    "provider": adapter.name,
                    "reason": reason,
                    "error_type": type(exc).__name__,
                }
            },
        )
        return adapter.result(status, reason=reason)
