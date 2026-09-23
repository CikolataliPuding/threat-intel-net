"""CLOSED -> OPEN -> HALF_OPEN circuit breaker (PROJECT_SPEC Section 13.2).

State is kept in Redis. The clock is injected for testability (Section 29).
"""

from __future__ import annotations

from collections.abc import Callable

Clock = Callable[[], float]


class CircuitBreaker:
    def __init__(self, failure_threshold: int, open_seconds: int, clock: Clock) -> None:
        self._failure_threshold = failure_threshold
        self._open_seconds = open_seconds
        self._clock = clock

    async def allow(self, provider: str) -> bool:
        raise NotImplementedError("TODO(spec: Section 13.2)")
