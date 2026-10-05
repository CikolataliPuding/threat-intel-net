"""FR-07 / NFR-07: circuit breaker states with an injected clock, no sleep (Section 29)."""

from __future__ import annotations

import fakeredis
import pytest
from threatnet_engine.enrich.circuit_breaker import CircuitBreaker, CircuitState


class FakeClock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def redis() -> fakeredis.FakeAsyncRedis:
    return fakeredis.FakeAsyncRedis()


@pytest.fixture
def breaker(redis: fakeredis.FakeAsyncRedis, clock: FakeClock) -> CircuitBreaker:
    return CircuitBreaker(redis, failure_threshold=5, open_seconds=60, clock=clock)


async def _fail(breaker: CircuitBreaker, n: int) -> None:
    for _ in range(n):
        await breaker.record_failure("vt")


async def test_closed_by_default(breaker: CircuitBreaker) -> None:
    assert await breaker.allow("vt")
    assert (await breaker.snapshot("vt")).state is CircuitState.CLOSED


async def test_opens_after_five_consecutive_failures(breaker: CircuitBreaker) -> None:
    await _fail(breaker, 4)
    assert await breaker.allow("vt")
    await _fail(breaker, 1)
    assert (await breaker.snapshot("vt")).state is CircuitState.OPEN
    assert not await breaker.allow("vt")


async def test_success_resets_the_failure_count(breaker: CircuitBreaker) -> None:
    await _fail(breaker, 4)
    await breaker.record_success("vt")
    await _fail(breaker, 4)
    assert await breaker.allow("vt")


async def test_half_open_after_open_period_allows_exactly_one_trial(
    breaker: CircuitBreaker, clock: FakeClock
) -> None:
    await _fail(breaker, 5)
    clock.now += 59
    assert not await breaker.allow("vt")
    clock.now += 1
    assert await breaker.allow("vt")
    assert (await breaker.snapshot("vt")).state is CircuitState.HALF_OPEN
    assert not await breaker.allow("vt"), "second caller must wait for the trial"


async def test_trial_success_closes(breaker: CircuitBreaker, clock: FakeClock) -> None:
    await _fail(breaker, 5)
    clock.now += 60
    assert await breaker.allow("vt")
    await breaker.record_success("vt")
    snap = await breaker.snapshot("vt")
    assert snap.state is CircuitState.CLOSED
    assert snap.failures == 0
    assert await breaker.allow("vt")


async def test_trial_failure_reopens_for_another_period(
    breaker: CircuitBreaker, clock: FakeClock
) -> None:
    await _fail(breaker, 5)
    clock.now += 60
    assert await breaker.allow("vt")
    await breaker.record_failure("vt")
    assert (await breaker.snapshot("vt")).state is CircuitState.OPEN
    clock.now += 30
    assert not await breaker.allow("vt")
    clock.now += 30
    assert await breaker.allow("vt")


async def test_state_is_shared_between_instances(
    redis: fakeredis.FakeAsyncRedis, clock: FakeClock
) -> None:
    engine_a = CircuitBreaker(redis, 5, 60, clock)
    engine_b = CircuitBreaker(redis, 5, 60, clock)
    await _fail(engine_a, 5)
    assert not await engine_b.allow("vt")


async def test_providers_are_independent(breaker: CircuitBreaker) -> None:
    await _fail(breaker, 5)
    assert await breaker.allow("abuseipdb")


async def test_from_policy(redis: fakeredis.FakeAsyncRedis, clock: FakeClock) -> None:
    b = CircuitBreaker.from_policy(
        redis, {"circuit_breaker": {"failure_threshold": 2, "open_seconds": 10}}, clock
    )
    await b.record_failure("x")
    await b.record_failure("x")
    assert not await b.allow("x")
