"""Redis ports of the Normalizer (Sections 12.3, 13.1) against fakeredis."""

from __future__ import annotations

from datetime import timedelta
from uuid import uuid4

import pytest
from engine_fakes import NOW, fixed_clock, real_policy
from fakeredis import FakeAsyncRedis
from threatnet_engine.state.redis_store import (
    RedisDynamicWhitelist,
    RedisIndicatorStore,
    RedisProcessedEvents,
    RedisSensorRegistry,
    RedisWindowStore,
)
from threatnet_shared.enums import IndicatorState, Outcome, SensorStatus
from threatnet_shared.schemas import Decision, ScoreBreakdown


@pytest.fixture
def redis() -> FakeAsyncRedis:
    return FakeAsyncRedis()


async def test_windows_count_types_and_sensors(redis: FakeAsyncRedis) -> None:
    windows = RedisWindowStore(redis, real_policy, fixed_clock)
    await windows.add("1.2.3.4", uuid4(), "ssh-01", "login_failed", NOW)
    await windows.add("1.2.3.4", uuid4(), "ssh-01", "login_failed", NOW)
    snap = await windows.add("1.2.3.4", uuid4(), "ssh-02", "command", NOW)
    assert snap.event_counts == {"login_failed": 2, "command": 1}
    assert snap.distinct_sensors == 2


async def test_redelivered_event_is_counted_once(redis: FakeAsyncRedis) -> None:  # #104
    windows, event_id = RedisWindowStore(redis, real_policy, fixed_clock), uuid4()
    await windows.add("1.2.3.4", event_id, "ssh-01", "login_failed", NOW)
    snap = await windows.add("1.2.3.4", event_id, "ssh-01", "login_failed", NOW)
    assert snap.event_counts == {"login_failed": 1}


async def test_events_older_than_the_window_drop_out(redis: FakeAsyncRedis) -> None:
    windows = RedisWindowStore(redis, real_policy, fixed_clock)
    old = NOW - timedelta(seconds=real_policy().windows.behavior_seconds + 1)
    await windows.add("1.2.3.4", uuid4(), "ssh-01", "file_download", old)
    snap = await windows.add("1.2.3.4", uuid4(), "ssh-02", "connection", NOW)
    assert snap.event_counts == {"connection": 1}
    assert snap.distinct_sensors == 1


async def test_registry_reads_the_sensor_hash(redis: FakeAsyncRedis) -> None:
    await redis.hset(
        "sensor:ssh-01", mapping={"sensor_type": "honeypot_ssh", "zone": "dmz", "status": "ACTIVE"}
    )
    await redis.hset("sensor:broken", mapping={"zone": "dmz"})
    registry = RedisSensorRegistry(redis)
    record = await registry.lookup("ssh-01")
    assert record is not None
    assert record.status == SensorStatus.ACTIVE
    assert await registry.lookup("broken") is None  # incomplete -> treated as unregistered
    assert await registry.lookup("nobody") is None


async def test_dynamic_whitelist_and_processed_events(redis: FakeAsyncRedis) -> None:
    await redis.sadd("whitelist:dynamic", "8.8.4.4")
    assert await RedisDynamicWhitelist(redis).contains("8.8.4.4")
    processed, event_id = RedisProcessedEvents(redis, ttl_seconds=60), uuid4()
    assert not await processed.is_processed(event_id)
    await processed.mark(event_id)
    assert await processed.is_processed(event_id)


def decision(outcome: Outcome, ttl: int | None = None) -> Decision:
    b = ScoreBreakdown(
        behavior=80, reputation=None, spread=100, weights_used={}, source_confidence=1.0, total=88
    )
    return Decision(
        ip="1.2.3.4",
        score=88,
        breakdown=b,
        outcome=outcome,
        ttl_seconds=ttl,
        strategy="weighted_v1",
        policy_version=2,
        triggering_event_id=uuid4(),
        reason="test",
        created_at=NOW,
    )


async def test_indicator_store_records_blocks(redis: FakeAsyncRedis) -> None:
    store = RedisIndicatorStore(redis)
    assert await store.snapshot("1.2.3.4") is None
    await store.record(decision(Outcome.PENDING_APPROVAL))
    snap = await store.snapshot("1.2.3.4")
    assert snap is not None
    assert (snap.state, snap.block_count) == (IndicatorState.PENDING_APPROVAL, 0)
    await store.record(decision(Outcome.AUTO_BLOCK, ttl=3600))
    snap = await store.snapshot("1.2.3.4")
    assert snap is not None
    assert (snap.state, snap.block_count) == (IndicatorState.BLOCKED, 1)
    assert snap.block_expires_at == NOW + timedelta(seconds=3600)


async def test_indicator_store_keeps_the_first_seen_time(redis: FakeAsyncRedis) -> None:  # #108
    store = RedisIndicatorStore(redis)
    await store.record(decision(Outcome.MONITOR))
    later = decision(Outcome.AUTO_BLOCK, ttl=3600).model_copy(
        update={"created_at": NOW + timedelta(minutes=5)}
    )
    await store.record(later)
    snap = await store.snapshot("1.2.3.4")
    assert snap is not None
    assert snap.first_seen == NOW  # set by the first decision, not moved by later ones
