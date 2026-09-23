"""CLOSED -> OPEN -> HALF_OPEN devre kesici (PROJECT_SPEC Bölüm 13.2).

Durum Redis'te tutulur. Test edilebilirlik için saat enjekte edilir (Bölüm 29).
"""
from __future__ import annotations

from typing import Callable

Clock = Callable[[], float]


class CircuitBreaker:
    def __init__(self, failure_threshold: int, open_seconds: int, clock: Clock) -> None:
        self._failure_threshold = failure_threshold
        self._open_seconds = open_seconds
        self._clock = clock

    async def allow(self, provider: str) -> bool:
        raise NotImplementedError("TODO(spec: Bölüm 13.2)")
