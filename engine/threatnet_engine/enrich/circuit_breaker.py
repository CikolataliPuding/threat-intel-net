"""CLOSED -> OPEN -> HALF_OPEN circuit breaker (PROJECT_SPEC Section 13.2, ADR-006).

State lives in Redis (`cb:{provider}`) so both engine instances share it and the panel can show
it. The clock is injected for testability (Section 29).

- CLOSED: calls allowed; `failure_threshold` consecutive failures -> OPEN.
- OPEN: no calls for `open_seconds`.
- HALF_OPEN: exactly one trial call (a `SET NX` trial lock shared by all instances); success ->
  CLOSED, failure -> OPEN again. If the trial never reports back, the lock expires after
  `open_seconds` and another trial is allowed.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from redis.asyncio import Redis

from ..clock import Clock


class CircuitState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


# threatnet_circuit_state gauge values (Section 22.4)
METRIC_VALUE = {CircuitState.CLOSED: 0, CircuitState.HALF_OPEN: 1, CircuitState.OPEN: 2}


@dataclass(frozen=True)
class CircuitSnapshot:
    state: CircuitState
    failures: int
    opened_at: float | None


class CircuitBreaker:
    def __init__(
        self,
        redis: Redis,
        failure_threshold: int,
        open_seconds: int,
        clock: Clock,
    ) -> None:
        self._redis = redis
        self._failure_threshold = failure_threshold
        self._open_seconds = open_seconds
        self._clock = clock

    @classmethod
    def from_policy(cls, redis: Redis, enrichment: dict[str, Any], clock: Clock) -> CircuitBreaker:
        cfg = enrichment["circuit_breaker"]
        return cls(redis, int(cfg["failure_threshold"]), int(cfg["open_seconds"]), clock)

    @staticmethod
    def _key(provider: str) -> str:
        return f"cb:{provider}"

    @staticmethod
    def _trial_key(provider: str) -> str:
        return f"cb:{provider}:trial"

    async def snapshot(self, provider: str) -> CircuitSnapshot:
        state, failures, opened_at = await self._redis.hmget(
            self._key(provider), ["state", "failures", "opened_at"]
        )
        return CircuitSnapshot(
            state=CircuitState(_s(state) or CircuitState.CLOSED),
            failures=int(failures or 0),
            opened_at=float(opened_at) if opened_at is not None else None,
        )

    async def allow(self, provider: str) -> bool:
        snap = await self.snapshot(provider)
        if snap.state is CircuitState.CLOSED:
            return True
        if snap.state is CircuitState.OPEN:
            opened_at = snap.opened_at or 0.0
            if self._clock() - opened_at < self._open_seconds:
                return False
        # OPEN period over, or HALF_OPEN: only the instance that wins the trial lock may call.
        acquired = await self._redis.set(
            self._trial_key(provider), "1", nx=True, px=self._open_seconds * 1000
        )
        if not acquired:
            return False
        await self._redis.hset(self._key(provider), "state", CircuitState.HALF_OPEN.value)
        return True

    async def record_success(self, provider: str) -> None:
        snap = await self.snapshot(provider)
        if snap.state is CircuitState.CLOSED and snap.failures == 0:
            return
        await self._redis.hset(
            self._key(provider), mapping={"state": CircuitState.CLOSED.value, "failures": 0}
        )
        await self._redis.hdel(self._key(provider), "opened_at")
        await self._redis.delete(self._trial_key(provider))

    async def record_failure(self, provider: str) -> None:
        key = self._key(provider)
        snap = await self.snapshot(provider)
        if snap.state is CircuitState.HALF_OPEN:
            await self._open(provider)
            return
        failures = await self._redis.hincrby(key, "failures", 1)
        if failures >= self._failure_threshold and snap.state is CircuitState.CLOSED:
            await self._open(provider)

    async def _open(self, provider: str) -> None:
        await self._redis.hset(
            self._key(provider),
            mapping={"state": CircuitState.OPEN.value, "opened_at": repr(self._clock())},
        )
        await self._redis.delete(self._trial_key(provider))


def _s(value: Any) -> str | None:
    if value is None:
        return None
    return value.decode() if isinstance(value, bytes) else str(value)
