"""Normalizer (Section 13.1): every step, with in-memory ports."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from engine_fakes import (
    NOW,
    FakeIndicators,
    FakeProcessed,
    FakeRegistry,
    FakeWhitelist,
    FakeWindows,
    fixed_clock,
    raw_event,
    real_policy,
)
from threatnet_engine.normalize.normalizer import (
    UNKNOWN_ZONE,
    EventRejected,
    Normalizer,
    SensorRecord,
    classify_ip,
)
from threatnet_engine.pipeline import PipelineContext
from threatnet_shared.enums import IPClass, SensorStatus
from threatnet_shared.schemas import RawEvent


def make(**ports: Any) -> Normalizer:
    return Normalizer(
        policy=real_policy,
        registry=ports.get("registry", FakeRegistry()),
        processed=ports.get("processed", FakeProcessed()),
        whitelist=ports.get("whitelist", FakeWhitelist()),
        windows=ports.get("windows", FakeWindows()),
        indicators=ports.get("indicators", FakeIndicators()),
        clock=fixed_clock,
    )


async def run(raw: RawEvent, normalizer: Normalizer | None = None) -> PipelineContext:
    ctx = await (normalizer or make()).normalize(raw, amqp_user_id=raw.sensor_id)
    assert ctx is not None
    return ctx


async def test_happy_path_takes_zone_and_status_from_the_registry() -> None:
    ctx = await run(raw_event())
    e = ctx.event
    assert (e.ip_class, e.sensor_zone, e.sensor_status) == (
        IPClass.PRIVATE,
        "dmz",
        SensorStatus.ACTIVE,
    )
    assert e.received_at == NOW
    assert e.source_confidence == 1.0
    assert ctx.window.event_counts == {"login_failed": 1}
    assert ctx.policy.version == real_policy().version


@pytest.mark.parametrize("user_id", ["ssh-02", None])
async def test_user_id_must_match_sensor_id(user_id: str | None) -> None:  # T-12
    with pytest.raises(EventRejected) as err:
        await make().normalize(raw_event(), amqp_user_id=user_id)
    assert err.value.reason == "user_id_mismatch"
    assert err.value.security_alert


async def test_invalid_ip_is_rejected() -> None:
    with pytest.raises(EventRejected, match="invalid_src_ip"):
        await run(raw_event(src_ip="not-an-ip"))


async def test_ip_is_canonical() -> None:
    ctx = await run(raw_event(src_ip="2001:4860:4860:0:0:0:0:8888"))
    assert ctx.event.src_ip == "2001:4860:4860::8888"
    assert ctx.event.ip_class == IPClass.PUBLIC


@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        ("8.8.8.8", IPClass.PUBLIC),
        ("10.1.2.3", IPClass.PRIVATE),
        ("172.30.0.15", IPClass.PRIVATE),
        ("127.0.0.1", IPClass.RESERVED),
        ("169.254.1.1", IPClass.RESERVED),
        ("100.64.0.1", IPClass.RESERVED),  # carrier-grade NAT: never sent out either
        ("224.0.0.1", IPClass.RESERVED),
    ],
)
def test_classify_ip(ip: str, expected: IPClass) -> None:
    import ipaddress

    assert classify_ip(ipaddress.ip_address(ip)) == expected


async def test_future_timestamp_beyond_the_skew_limit_is_rejected() -> None:
    limit = real_policy().normalization.max_clock_skew_seconds
    with pytest.raises(EventRejected, match="clock_skew"):
        await run(raw_event(timestamp=NOW + timedelta(seconds=limit + 1)))
    ctx = await run(raw_event(timestamp=NOW + timedelta(seconds=limit)))
    assert ctx.event.timestamp == NOW + timedelta(seconds=limit)


async def test_duplicate_event_leaves_the_pipeline() -> None:  # Rule 7
    raw = raw_event()
    processed = FakeProcessed()
    processed.ids.add(raw.event_id)
    assert await make(processed=processed).normalize(raw, amqp_user_id="ssh-01") is None


async def test_redelivered_event_is_not_counted_twice() -> None:  # Section 13.1 step 7, #104
    raw, windows = raw_event(), FakeWindows()
    normalizer = make(windows=windows)
    await run(raw, normalizer)
    ctx = await run(raw, normalizer)  # crash before the DB write: delivered again
    assert ctx.window.event_counts == {"login_failed": 1}


@pytest.mark.parametrize(
    ("ip", "dynamic"), [("172.20.4.4", set()), ("8.8.4.4", {"8.8.4.4"})]  # static CIDR; panel list
)
async def test_whitelist_static_and_dynamic(ip: str, dynamic: set[str]) -> None:
    ctx = await run(raw_event(src_ip=ip), make(whitelist=FakeWhitelist(dynamic)))
    assert ctx.event.is_whitelisted


async def test_unregistered_sensor_is_treated_as_quarantined() -> None:  # Section 12.3
    ctx = await run(raw_event(sensor_id="ssh-99"))
    assert ctx.event.sensor_status == SensorStatus.QUARANTINED
    assert ctx.event.sensor_zone == UNKNOWN_ZONE
    assert ctx.event.source_confidence == 0.0


@pytest.mark.parametrize(
    "status", [SensorStatus.QUARANTINED, SensorStatus.DISABLED, SensorStatus.REJECTED]
)
async def test_non_scoring_sensors_get_zero_confidence(status: SensorStatus) -> None:
    registry = FakeRegistry({"ssh-01": SensorRecord("honeypot_ssh", "dmz", status)})
    ctx = await run(raw_event(), make(registry=registry))
    assert ctx.event.source_confidence == 0.0


@pytest.mark.parametrize(("sensor_type", "confidence"), [("auth_log", 0.5), ("telnet", 0.5)])
async def test_confidence_comes_from_the_registered_type(
    sensor_type: str, confidence: float
) -> None:
    # The registry's type counts, not the event's claim (Rule 14); unknown types use `default`.
    registry = FakeRegistry({"ssh-01": SensorRecord(sensor_type, "dmz", SensorStatus.ACTIVE)})
    ctx = await run(raw_event(sensor_type="honeypot_ssh"), make(registry=registry))
    assert ctx.event.source_confidence == confidence


async def test_zone_claimed_in_the_event_is_ignored() -> None:  # Rule 14
    raw = raw_event(details={"sensor_zone": "internal"})
    ctx = await run(raw)
    assert ctx.event.sensor_zone == "dmz"
