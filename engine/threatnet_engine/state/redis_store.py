"""Redis implementations of the Normalizer's ports (PROJECT_SPEC Sections 12.3, 13.1).

Spec keys:
- `win:events:{ip}`  sorted set, member `<event_type>|<event_id>`, score = event time (13.1 step 7)
- `win:sensors:{ip}` sorted set, member `<sensor_id>`, score = latest event time
- `whitelist:dynamic` set of IPs added from the panel (13.1 step 5)
- `sensor:{id}`      hash {sensor_type, zone, status} (registry view, Section 12.3)

Interim until the persistence layer is merged (#87, Section 15) — marked INTERIM below:
- `processed:{event_id}` replaces the UNIQUE `events.event_id` check (Rule 7);
- `indicator:{ip}` replaces the `indicators` row (state, block_count, block expiry).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from uuid import UUID

from redis.asyncio import Redis
from threatnet_shared.enums import IndicatorState, Outcome, SensorStatus
from threatnet_shared.schemas import Decision, PolicyConfig

from ..clock import Clock
from ..normalize.normalizer import SensorRecord
from ..pipeline import IndicatorSnapshot, WindowSnapshot

_STATE_AFTER = {
    Outcome.AUTO_BLOCK: IndicatorState.BLOCKED,
    Outcome.PENDING_APPROVAL: IndicatorState.PENDING_APPROVAL,
    Outcome.ALERT: IndicatorState.ALERTED,
    Outcome.MONITOR: IndicatorState.MONITORING,
}


def _decode(value: bytes | str) -> str:
    return value.decode() if isinstance(value, bytes) else value


class RedisWindowStore:
    """Idempotent per event: the member contains the event_id, so a redelivery adds nothing."""

    def __init__(self, redis: Redis, policy: Callable[[], PolicyConfig], clock: Clock) -> None:
        self._redis = redis
        self._policy = policy
        self._clock = clock

    async def add(
        self, ip: str, event_id: UUID, sensor_id: str, event_type: str, ts: datetime
    ) -> WindowSnapshot:
        windows = self._policy().windows
        now = self._clock()
        events_key, sensors_key = f"win:events:{ip}", f"win:sensors:{ip}"
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.zadd(events_key, {f"{event_type}|{event_id}": ts.timestamp()})
            pipe.zadd(sensors_key, {sensor_id: ts.timestamp()}, gt=True)
            pipe.zremrangebyscore(events_key, "-inf", now - windows.behavior_seconds)
            pipe.zremrangebyscore(sensors_key, "-inf", now - windows.spread_seconds)
            pipe.expire(events_key, windows.behavior_seconds)
            pipe.expire(sensors_key, windows.spread_seconds)
            pipe.zrange(events_key, 0, -1)
            pipe.zcard(sensors_key)
            *_, members, sensors = await pipe.execute()
        counts = Counter(_decode(m).split("|", 1)[0] for m in members)
        return WindowSnapshot(event_counts=dict(counts), distinct_sensors=int(sensors))


class RedisDynamicWhitelist:
    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def contains(self, ip: str) -> bool:
        return bool(await self._redis.sismember("whitelist:dynamic", ip))


class RedisSensorRegistry:
    """Read side of the registry. Written by the registry module / panel (write-through, #104)."""

    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def lookup(self, sensor_id: str) -> SensorRecord | None:
        raw = await self._redis.hgetall(f"sensor:{sensor_id}")
        if not raw:
            return None
        data = {_decode(k): _decode(v) for k, v in raw.items()}
        try:
            return SensorRecord(data["sensor_type"], data["zone"], SensorStatus(data["status"]))
        except (KeyError, ValueError):
            return None  # an incomplete entry counts as "not registered" -> quarantined


class RedisProcessedEvents:
    """INTERIM (#87): stands in for the UNIQUE `events.event_id` constraint."""

    def __init__(self, redis: Redis, ttl_seconds: int) -> None:
        self._redis = redis
        self._ttl = ttl_seconds

    async def is_processed(self, event_id: UUID) -> bool:
        return bool(await self._redis.exists(f"processed:{event_id}"))

    async def mark(self, event_id: UUID) -> None:
        await self._redis.set(f"processed:{event_id}", 1, ex=self._ttl)


class RedisIndicatorStore:
    """INTERIM (#87, #89): stands in for the `indicators` row until persistence and the action
    agent are merged. In the final design the action agent increments `block_count` after a
    successful block (Section 14); here the engine records the decision it published."""

    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def snapshot(self, ip: str) -> IndicatorSnapshot | None:
        raw = await self._redis.hgetall(f"indicator:{ip}")
        if not raw:
            return None
        data = {_decode(k): _decode(v) for k, v in raw.items()}
        expires = data.get("block_expires_at")
        first_seen = data.get("first_seen")
        return IndicatorSnapshot(
            state=IndicatorState(data["state"]),
            block_count=int(data.get("block_count", 0)),
            block_expires_at=datetime.fromisoformat(expires) if expires else None,
            first_seen=datetime.fromisoformat(first_seen) if first_seen else None,
        )

    async def record(self, decision: Decision) -> None:
        key = f"indicator:{decision.ip}"
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.hset(key, "state", _STATE_AFTER[decision.outcome].value)
            # The first event of an IP always yields a decision (there is no open item yet), so
            # the first decision's time is when the IP was first seen. Set once, never moved.
            pipe.hsetnx(key, "first_seen", decision.created_at.astimezone(UTC).isoformat())
            if decision.outcome == Outcome.AUTO_BLOCK and decision.ttl_seconds:
                created = decision.created_at.astimezone(UTC)
                expires = created + timedelta(seconds=decision.ttl_seconds)
                pipe.hset(key, "block_expires_at", expires.isoformat())
                pipe.hincrby(key, "block_count", 1)
            await pipe.execute()
