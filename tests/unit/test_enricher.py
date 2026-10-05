"""Enricher: tiered policy, cache-aside, breaker, rate limit, degraded mode (ADR-006, QS-07)."""

from __future__ import annotations

from typing import Any

import fakeredis
import pytest
from enrich_helpers import (
    ENRICHMENT_POLICY,
    FakeLocal,
    FakePrimary,
    FakeSecondary,
    failure,
    make_ctx,
)
from redis.exceptions import ConnectionError as RedisConnectionError
from threatnet_engine.enrich.adapters.base import ConfigError, ThreatIntelAdapter
from threatnet_engine.enrich.cache import ReputationCache
from threatnet_engine.enrich.circuit_breaker import CircuitBreaker, CircuitState
from threatnet_engine.enrich.enricher import Enricher, EnrichmentPolicy
from threatnet_engine.enrich.rate_limiter import TokenBucketRateLimiter
from threatnet_shared.enums import Completeness, ProviderStatus
from threatnet_shared.schemas import EnrichmentResult


class FakeClock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


class History:
    def __init__(self, types: set[str]) -> None:
        self.types = types

    async def stats(self, ip: str) -> dict[str, Any]:
        return {"events_10m": 47, "distinct_sensors_10m": 2, "previous_blocks": 1}

    async def event_types(self, ip: str) -> set[str]:
        return self.types


def make_enricher(
    adapters: list[ThreatIntelAdapter],
    redis: Any = None,
    clock: FakeClock | None = None,
    history: History | None = None,
    policy: dict[str, Any] | None = None,
) -> Enricher:
    redis = redis or fakeredis.FakeAsyncRedis()
    clock = clock or FakeClock()
    pol = policy or ENRICHMENT_POLICY
    return Enricher(
        adapters,
        EnrichmentPolicy.from_policy(pol),
        ReputationCache(redis),
        CircuitBreaker.from_policy(redis, pol, clock),
        TokenBucketRateLimiter(redis, clock),
        history,
    )


async def enrich(enricher: Enricher, **kw: Any) -> EnrichmentResult:
    ctx = await enricher.process(make_ctx(**kw))
    assert ctx.enrichment is not None
    return ctx.enrichment


def statuses(result: EnrichmentResult) -> dict[str, str]:
    return {name: r.status for name, r in result.providers.items()}


async def test_clear_bad_ip_skips_virustotal() -> None:
    primary, secondary = (
        FakePrimary({"abuse_confidence": 92, "total_reports": 311}),
        FakeSecondary(),
    )
    result = await enrich(make_enricher([FakeLocal(), primary, secondary]))
    assert statuses(result) == {"geoip": "ok", "abuseipdb": "ok", "virustotal": "skipped"}
    assert result.providers["virustotal"].data == {"reason": "tiered_policy"}
    assert secondary.calls == []
    assert result.completeness == Completeness.PARTIAL  # same as the Section 10.3 example


async def test_clear_good_ip_skips_virustotal() -> None:
    secondary = FakeSecondary()
    await enrich(
        make_enricher([FakePrimary({"abuse_confidence": 5, "total_reports": 1}), secondary])
    )
    assert secondary.calls == []


@pytest.mark.parametrize("score", [20, 45, 79])
async def test_ambiguous_band_asks_virustotal(score: int) -> None:
    secondary = FakeSecondary()
    result = await enrich(
        make_enricher([FakePrimary({"abuse_confidence": score, "total_reports": 2}), secondary])
    )
    assert secondary.calls == ["8.8.8.8"]
    assert result.completeness == Completeness.FULL


@pytest.mark.parametrize("score", [19, 80])
async def test_band_edges_are_inclusive_only_inside(score: int) -> None:
    secondary = FakeSecondary()
    await enrich(
        make_enricher([FakePrimary({"abuse_confidence": score, "total_reports": 2}), secondary])
    )
    assert secondary.calls == []


async def test_primary_unavailable_asks_virustotal() -> None:
    secondary = FakeSecondary()
    result = await enrich(make_enricher([FakePrimary(error=failure()), secondary]))
    assert statuses(result) == {"abuseipdb": "error", "virustotal": "ok"}
    assert result.completeness == Completeness.PARTIAL


@pytest.mark.parametrize("event_type", ["connection", "http_probe"])
async def test_tier0_connection_only_never_external(event_type: str) -> None:
    """NFR-10 / T-03: spoofable traffic costs no quota and adds no reputation."""
    primary, secondary = FakePrimary(), FakeSecondary()
    result = await enrich(make_enricher([FakeLocal(), primary, secondary]), event_type=event_type)
    assert primary.calls == secondary.calls == []
    assert result.providers["abuseipdb"].data == {"reason": "event_types_only"}
    assert result.completeness == Completeness.NONE


async def test_tier0_uses_whole_window() -> None:
    primary = FakePrimary()
    enricher = make_enricher([primary], history=History({"connection", "login_failed"}))
    result = await enrich(enricher, event_type="connection")
    assert primary.calls == ["8.8.8.8"]
    assert result.internal["events_10m"] == 47


async def test_cache_hit_avoids_second_call() -> None:
    primary = FakePrimary({"abuse_confidence": 92, "total_reports": 311})
    enricher = make_enricher([primary])
    first = await enrich(enricher)
    second = await enrich(enricher)
    assert primary.calls == ["8.8.8.8"]
    assert first.providers["abuseipdb"].status == ProviderStatus.OK
    assert second.providers["abuseipdb"].status == ProviderStatus.CACHED
    assert second.providers["abuseipdb"].data["abuse_confidence"] == 92
    assert second.completeness == Completeness.FULL


async def test_cache_ttl_positive_and_negative() -> None:
    redis = fakeredis.FakeAsyncRedis()
    await enrich(make_enricher([FakePrimary({"abuse_confidence": 92, "total_reports": 3})], redis))
    assert await redis.ttl("ti:abuseipdb:8.8.8.8") == 600
    await enrich(
        make_enricher([FakePrimary({"abuse_confidence": 0, "total_reports": 0})], redis),
        ip="9.9.9.9",
    )
    assert await redis.ttl("ti:abuseipdb:9.9.9.9") == 3600


async def test_errors_are_not_cached() -> None:
    redis = fakeredis.FakeAsyncRedis()
    await enrich(make_enricher([FakePrimary(error=failure())], redis))
    assert await redis.get("ti:abuseipdb:8.8.8.8") is None


async def test_qs07_provider_500_opens_circuit_and_pipeline_continues() -> None:
    """QS-07: the mock API returns 500; pipeline continues, partial, breaker OPEN."""
    redis, clock = fakeredis.FakeAsyncRedis(), FakeClock()
    primary = FakePrimary(error=failure())
    enricher = make_enricher([FakeLocal(), primary], redis, clock)
    for i in range(5):
        result = await enrich(enricher, ip=f"8.8.4.{i + 1}")
        assert result.providers["abuseipdb"].status == ProviderStatus.ERROR
    breaker = CircuitBreaker.from_policy(redis, ENRICHMENT_POLICY, clock)
    assert (await breaker.snapshot("abuseipdb")).state is CircuitState.OPEN

    result = await enrich(enricher, ip="8.8.4.99")
    assert result.providers["abuseipdb"].status == ProviderStatus.CIRCUIT_OPEN
    assert result.providers["geoip"].status == ProviderStatus.OK
    assert len(primary.calls) == 5, "no call while the circuit is open"

    primary.error = None
    clock.now += 60
    result = await enrich(enricher, ip="8.8.4.100")
    assert result.providers["abuseipdb"].status == ProviderStatus.OK
    assert (await breaker.snapshot("abuseipdb")).state is CircuitState.CLOSED


async def test_bad_response_does_not_open_circuit() -> None:
    redis, clock = fakeredis.FakeAsyncRedis(), FakeClock()
    from threatnet_engine.enrich.adapters.http import invalid

    enricher = make_enricher([FakePrimary(error=invalid("x"))], redis, clock)
    for i in range(6):
        await enrich(enricher, ip=f"8.8.4.{i + 1}")
    breaker = CircuitBreaker.from_policy(redis, ENRICHMENT_POLICY, clock)
    assert (await breaker.snapshot("abuseipdb")).state is CircuitState.CLOSED


async def test_timeout_is_a_failure() -> None:
    policy = {**ENRICHMENT_POLICY, "timeout_seconds": 0.01}

    class Slow(FakePrimary):
        async def _query(self, ip: str) -> Any:
            import asyncio

            await asyncio.sleep(1)
            return await super()._query(ip)

    result = await enrich(make_enricher([Slow()], policy=policy))
    assert result.providers["abuseipdb"].status == ProviderStatus.ERROR
    assert result.providers["abuseipdb"].data == {"reason": "timeout"}


async def test_rate_limited_does_not_wait() -> None:
    policy = {**ENRICHMENT_POLICY, "rate_limits": {"abuseipdb": {"per_minute": 1}}}
    primary = FakePrimary()
    enricher = make_enricher([primary], policy=policy)
    await enrich(enricher, ip="8.8.4.1")
    result = await enrich(enricher, ip="8.8.4.2")
    assert result.providers["abuseipdb"].status == ProviderStatus.RATE_LIMITED
    assert primary.calls == ["8.8.4.1"]


async def test_adapter_default_rate_limit_used_without_policy_entry() -> None:
    policy = {k: v for k, v in ENRICHMENT_POLICY.items() if k != "rate_limits"}
    make_enricher([FakePrimary()], policy=policy)  # FakeExternal defaults: 100/min


def test_invalid_rate_limit_rejected_at_startup() -> None:
    policy = {**ENRICHMENT_POLICY, "rate_limits": {"abuseipdb": {"per_week": 3}}}
    with pytest.raises(ConfigError):
        make_enricher([FakePrimary()], policy=policy)


class BrokenRedis(fakeredis.FakeAsyncRedis):
    async def get(self, *args: Any, **kwargs: Any) -> Any:
        raise RedisConnectionError("down")


async def test_degraded_mode_without_redis() -> None:
    """Section 21: Redis down -> no external calls, local adapters still run."""
    primary = FakePrimary()
    result = await enrich(make_enricher([FakeLocal(), primary], redis=BrokenRedis()))
    assert primary.calls == []
    assert result.providers["abuseipdb"].data == {"reason": "degraded"}
    assert result.providers["geoip"].status == ProviderStatus.OK


async def test_unexpected_adapter_bug_does_not_stop_pipeline() -> None:
    result = await enrich(make_enricher([FakePrimary(error=KeyError("bug"))]))
    assert result.providers["abuseipdb"].status == ProviderStatus.ERROR


async def test_history_failure_is_tolerated() -> None:
    class BrokenHistory(History):
        async def stats(self, ip: str) -> dict[str, Any]:
            raise RuntimeError("db down")

    result = await enrich(make_enricher([FakePrimary()], history=BrokenHistory(set())))
    assert result.internal == {}
    assert result.providers["abuseipdb"].status == ProviderStatus.OK


async def test_no_reputation_provider_is_none() -> None:
    result = await enrich(make_enricher([FakeLocal()]))
    assert result.completeness == Completeness.NONE
