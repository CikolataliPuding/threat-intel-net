"""Engine message handling (Sections 11, 13.5, 21): ack / reject / redeliver and what is published.

Uses fakeredis and in-memory stand-ins for the broker message and exchanges, so the rules
"write first, then publish, ack last", "invalid -> DLQ" and "failure -> redeliver" are tested
without RabbitMQ.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import pytest
from engine_fakes import ROOT, fixed_clock, raw_event
from fakeredis import FakeAsyncRedis
from threatnet_engine.main import Engine, Settings
from threatnet_shared import mq
from threatnet_shared.schemas import RawEvent


@dataclass
class FakeExchange:
    published: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    async def publish(self, message: Any, routing_key: str = "") -> None:
        self.published.append((routing_key, json.loads(message.body)))


@dataclass
class FakeMessage:
    body: bytes
    user_id: str | None
    outcome: str = "pending"
    requeue: bool | None = None

    async def ack(self) -> None:
        self.outcome = "ack"

    async def reject(self, requeue: bool = False) -> None:
        self.outcome, self.requeue = "reject", requeue

    async def nack(self, requeue: bool = True) -> None:
        self.outcome, self.requeue = "nack", requeue


class Topology:
    def __init__(self) -> None:
        self.default, self.decisions, self.alerts = FakeExchange(), FakeExchange(), FakeExchange()


@pytest.fixture
async def engine() -> Engine:
    redis = FakeAsyncRedis()
    for sensor_id, (sensor_type, zone) in {
        "ssh-01": ("honeypot_ssh", "dmz"),
        "ssh-02": ("honeypot_ssh", "dmz"),
        "http-01": ("honeypot_http", "dmz"),
        "ssh-int-01": ("honeypot_ssh", "internal"),
    }.items():
        await redis.hset(
            f"sensor:{sensor_id}",
            mapping={"sensor_type": sensor_type, "zone": zone, "status": "ACTIVE"},
        )
    settings = Settings(
        rabbitmq_url="amqp://unused",
        redis_url="redis://unused",
        policy_file=ROOT / "policy" / "policy.yaml",
        policy_reload_interval_s=5,
        instance_id="engine-test",
        raw_events_max_length=1000,
        dedup_ttl_s=60,
    )
    e = Engine(settings, clock=fixed_clock, redis=redis)
    e.topology = Topology()  # type: ignore[assignment]
    return e


def msg(raw: RawEvent, user_id: str | None = None) -> FakeMessage:
    return FakeMessage(
        raw.model_dump_json().encode(), user_id if user_id is not None else raw.sensor_id
    )


def outcomes(engine: Engine) -> list[tuple[int, str]]:
    topo: Topology = engine.topology  # type: ignore[assignment]
    return [(d["score"], d["outcome"]) for _, d in topo.decisions.published]


async def test_brute_force_publishes_decisions_and_one_block_command(engine: Engine) -> None:
    attack = [
        ("ssh-01", "login_failed"),
        ("ssh-01", "login_success"),
        ("ssh-02", "login_failed"),
        ("ssh-02", "command"),
        ("http-01", "http_exploit_attempt"),
    ]
    for sensor, event_type in attack:
        m = msg(raw_event(sensor_id=sensor, event_type=event_type))
        await engine.handle(m)  # type: ignore[arg-type]
        assert m.outcome == "ack"
    # no reputation in this lab run: weights renormalized; the 4th event changes no open item
    assert outcomes(engine) == [
        (14, "MONITOR"),
        (43, "MONITOR"),
        (66, "PENDING_APPROVAL"),
        (88, "AUTO_BLOCK"),
    ]
    topo: Topology = engine.topology  # type: ignore[assignment]
    [(routing_key, command)] = topo.default.published
    assert routing_key == mq.ACTIONS_QUEUE
    assert (command["action"], command["ip"], command["ttl_seconds"], command["actor"]) == (
        "BLOCK",
        "172.30.0.15",
        3600,
        "system",
    )
    assert command["decision_id"] == topo.decisions.published[-1][1]["decision_id"]  # NFR-08 chain


async def test_invalid_message_goes_to_the_dlq_at_once(engine: Engine) -> None:
    m = FakeMessage(b'{"not": "an event"}', "ssh-01")
    await engine.handle(m)  # type: ignore[arg-type]
    assert (m.outcome, m.requeue) == ("reject", False)
    assert outcomes(engine) == []


async def test_impersonation_is_rejected_with_a_security_alert(engine: Engine) -> None:  # T-12
    m = msg(raw_event(sensor_id="ssh-int-01"), user_id="ssh-01")
    await engine.handle(m)  # type: ignore[arg-type]
    assert (m.outcome, m.requeue) == ("reject", False)
    topo: Topology = engine.topology  # type: ignore[assignment]
    [(_, alert)] = topo.alerts.published
    assert (alert["type"], alert["severity"], alert["details"]["reason"]) == (
        "event_rejected",
        "high",
        "user_id_mismatch",
    )


async def test_redelivered_message_is_acked_without_a_second_decision(
    engine: Engine,
) -> None:  # Rule 7
    raw = raw_event()
    await engine.handle(msg(raw))  # type: ignore[arg-type]
    again = msg(raw)
    await engine.handle(again)  # type: ignore[arg-type]
    assert again.outcome == "ack"
    assert len(outcomes(engine)) == 1


async def test_internal_contact_publishes_an_alert(engine: Engine) -> None:  # ADR-010
    await engine.handle(msg(raw_event(sensor_id="ssh-int-01", src_ip="10.10.5.23")))  # type: ignore[arg-type]
    assert outcomes(engine) == [(14, "ALERT")]
    topo: Topology = engine.topology  # type: ignore[assignment]
    [(_, alert)] = topo.alerts.published
    assert (alert["type"], alert["target"]) == ("internal_zone", "10.10.5.23")


async def test_unexpected_failure_redelivers_and_acks_nothing(engine: Engine) -> None:  # Section 21
    async def broken(*_: Any) -> Any:
        raise ConnectionError("redis down")

    engine.windows.add = broken  # type: ignore[method-assign]
    m = msg(raw_event())
    await engine.handle(m)  # type: ignore[arg-type]
    assert (m.outcome, m.requeue) == ("nack", True)  # x-delivery-limit: DLQ after 3 attempts
    assert outcomes(engine) == []
