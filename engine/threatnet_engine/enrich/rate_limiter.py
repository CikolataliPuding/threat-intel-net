"""Token-bucket rate limiter in Redis (PROJECT_SPEC Section 13.2, ADR-006).

One bucket per provider and window (`rl:{provider}:minute`, `rl:{provider}:day`), shared by both
engine instances. All buckets of a provider are checked and consumed atomically in one Lua
script, so a request either takes a token from every bucket or from none. The caller never
waits: no token -> `rate_limited`.

`per_minute: n` -> capacity n, refill n/60 per second.
`per_day: n`    -> capacity n/24 (one hour of quota as burst), refill n/86400 per second.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass

from redis.asyncio import Redis

from ..clock import Clock

_WINDOWS = {"per_minute": ("minute", 60), "per_day": ("day", 86400)}

# KEYS: one per bucket. ARGV: now, then capacity and refill rate per bucket.
_LUA = """
local now = tonumber(ARGV[1])
local tokens = {}
local allowed = 1
for i, key in ipairs(KEYS) do
  local capacity = tonumber(ARGV[i * 2])
  local rate = tonumber(ARGV[i * 2 + 1])
  local state = redis.call('HMGET', key, 'tokens', 'ts')
  local t = tonumber(state[1])
  local ts = tonumber(state[2])
  if t == nil then t = capacity; ts = now end
  t = math.min(capacity, t + math.max(0, now - ts) * rate)
  tokens[i] = t
  if t < 1 then allowed = 0 end
end
local remaining = {}
for i, key in ipairs(KEYS) do
  local capacity = tonumber(ARGV[i * 2])
  local rate = tonumber(ARGV[i * 2 + 1])
  local t = tokens[i]
  if allowed == 1 then t = t - 1 end
  redis.call('HSET', key, 'tokens', tostring(t), 'ts', tostring(now))
  redis.call('EXPIRE', key, math.ceil(capacity / rate) + 60)
  remaining[i] = tostring(t)
end
return {allowed, remaining}
"""


@dataclass(frozen=True)
class RateLimit:
    window: str
    capacity: float
    refill_per_second: float

    @classmethod
    def parse(cls, spec: Mapping[str, int]) -> list[RateLimit]:
        limits: list[RateLimit] = []
        for name, value in spec.items():
            if name not in _WINDOWS:
                raise ValueError(f"unknown rate limit window {name!r}; use per_minute/per_day")
            if int(value) <= 0:
                raise ValueError(f"rate limit {name} must be positive")
            window, seconds = _WINDOWS[name]
            per_hour_burst = int(value) / 24 if window == "day" else int(value)
            limits.append(
                cls(window, float(max(1, math.floor(per_hour_burst))), int(value) / seconds)
            )
        return limits


@dataclass(frozen=True)
class Acquired:
    allowed: bool
    remaining: float  # tokens left in the tightest bucket (threatnet_provider_quota_remaining)


class TokenBucketRateLimiter:
    def __init__(self, redis: Redis, clock: Clock) -> None:
        self._redis = redis
        self._clock = clock
        self._script = redis.register_script(_LUA)

    @staticmethod
    def key(provider: str, window: str) -> str:
        return f"rl:{provider}:{window}"

    async def acquire(self, provider: str, limits: list[RateLimit]) -> Acquired:
        if not limits:
            return Acquired(True, math.inf)
        keys = [self.key(provider, limit.window) for limit in limits]
        args: list[str] = [repr(self._clock())]
        for limit in limits:
            args += [repr(limit.capacity), repr(limit.refill_per_second)]
        allowed, remaining = await self._script(keys=keys, args=args)
        return Acquired(bool(int(allowed)), min(float(r) for r in remaining))
