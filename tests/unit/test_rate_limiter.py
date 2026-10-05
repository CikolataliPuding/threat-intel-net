"""FR-07: token bucket shared in Redis; never waits (Section 13.2)."""

from __future__ import annotations

import fakeredis
import pytest
from threatnet_engine.enrich.rate_limiter import RateLimit, TokenBucketRateLimiter


class FakeClock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def limiter(clock: FakeClock) -> TokenBucketRateLimiter:
    return TokenBucketRateLimiter(fakeredis.FakeAsyncRedis(), clock)


def test_parse_per_minute() -> None:
    (limit,) = RateLimit.parse({"per_minute": 4})
    assert limit == RateLimit("minute", 4.0, 4 / 60)


def test_parse_per_day_bursts_one_hour_of_quota() -> None:
    (limit,) = RateLimit.parse({"per_day": 1000})
    assert limit.window == "day"
    assert limit.capacity == 41.0
    assert limit.refill_per_second == pytest.approx(1000 / 86400)


@pytest.mark.parametrize("spec", [{"per_hour": 5}, {"per_minute": 0}])
def test_parse_rejects_invalid(spec: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        RateLimit.parse(spec)


async def test_four_per_minute_then_denied(limiter: TokenBucketRateLimiter) -> None:
    limits = RateLimit.parse({"per_minute": 4})
    results = [(await limiter.acquire("virustotal", limits)).allowed for _ in range(5)]
    assert results == [True, True, True, True, False]


async def test_refills_over_time(limiter: TokenBucketRateLimiter, clock: FakeClock) -> None:
    limits = RateLimit.parse({"per_minute": 4})
    for _ in range(4):
        await limiter.acquire("virustotal", limits)
    assert not (await limiter.acquire("virustotal", limits)).allowed
    clock.now += 15  # 4/min -> one token every 15 s
    assert (await limiter.acquire("virustotal", limits)).allowed
    assert not (await limiter.acquire("virustotal", limits)).allowed


async def test_all_buckets_must_allow_and_none_is_consumed_on_denial(
    limiter: TokenBucketRateLimiter, clock: FakeClock
) -> None:
    limits = RateLimit.parse({"per_minute": 4, "per_day": 48})  # day bucket capacity 2
    assert (await limiter.acquire("vt", limits)).allowed
    assert (await limiter.acquire("vt", limits)).allowed
    denied = await limiter.acquire("vt", limits)
    assert not denied.allowed  # minute bucket still has 2 tokens, the day bucket has none
    assert denied.remaining < 1
    clock.now += 3600  # day bucket refills 2 tokens
    assert (await limiter.acquire("vt", limits)).allowed


async def test_remaining_reports_tightest_bucket(limiter: TokenBucketRateLimiter) -> None:
    acquired = await limiter.acquire("abuseipdb", RateLimit.parse({"per_day": 1000}))
    assert acquired.allowed
    assert acquired.remaining == pytest.approx(40.0)


async def test_no_limits_always_allowed(limiter: TokenBucketRateLimiter) -> None:
    assert (await limiter.acquire("geoip", [])).allowed


async def test_shared_between_instances(clock: FakeClock) -> None:
    redis = fakeredis.FakeAsyncRedis()
    a = TokenBucketRateLimiter(redis, clock)
    b = TokenBucketRateLimiter(redis, clock)
    limits = RateLimit.parse({"per_minute": 2})
    assert (await a.acquire("vt", limits)).allowed
    assert (await b.acquire("vt", limits)).allowed
    assert not (await a.acquire("vt", limits)).allowed
