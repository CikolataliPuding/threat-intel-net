"""The engine against a real RabbitMQ and Redis (Sections 11, 12.2, 13.5, 21; NFR-08, NFR-09,
T-01, T-12).

Runs only when TEST_RABBITMQ_URL (AMQP, admin user), TEST_RABBITMQ_MGMT_URL (management API, same
admin user) and TEST_REDIS_URL are set, and they must point to a DISPOSABLE broker and Redis
database (the CI services in .github/workflows/ci.yml): the test creates broker users, declares
the Section 11 topology and flushes the Redis database. Never point it at the lab broker.

Each sensor connects as its own broker user with the permissions of Section 12.2, the way the
sensor agent will (`tools/lab_setup.py` sets up the same users for the lab).
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import aio_pika
import httpx
import pytest
from aio_pika.abc import AbstractIncomingMessage
from redis.asyncio import Redis
from threatnet_engine.main import Engine, Settings
from threatnet_shared import mq
from threatnet_shared.schemas import RawEvent

RABBIT = os.environ.get("TEST_RABBITMQ_URL", "")
MGMT = os.environ.get("TEST_RABBITMQ_MGMT_URL", "")
REDIS = os.environ.get("TEST_REDIS_URL", "")
pytestmark = pytest.mark.skipif(
    not (RABBIT and MGMT and REDIS),
    reason="TEST_RABBITMQ_URL, TEST_RABBITMQ_MGMT_URL and TEST_REDIS_URL not set",
)

ROOT = Path(__file__).resolve().parents[2]
SENSORS = {
    "ssh-01": ("honeypot_ssh", "dmz"),
    "ssh-02": ("honeypot_ssh", "dmz"),
    "http-01": ("honeypot_http", "dmz"),
}
ATTACKER = "172.30.0.15"
LOGIN = {"username": "root", "password_masked": "1****6", "password_length": 6}
TIMEOUT_S = 15.0


def _sensor_url(sensor_id: str, password: str) -> str:
    """The AMQP URL of TEST_RABBITMQ_URL with a sensor's own credentials."""
    parts = urlsplit(RABBIT)
    netloc = f"{quote(sensor_id, safe='')}:{quote(password, safe='')}@{parts.hostname}"
    if parts.port:
        netloc += f":{parts.port}"
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


@pytest.fixture(scope="module")
def sensor_password() -> str:
    """Broker users for the sensors, with the permissions of Section 12.2."""
    password = secrets.token_urlsafe(24)
    parts = urlsplit(MGMT)
    base = urlunsplit((parts.scheme, f"{parts.hostname}:{parts.port}", "", "", ""))
    auth = (parts.username or "", parts.password or "")
    with httpx.Client(base_url=base, auth=auth, timeout=10) as client:
        for sensor_id, (sensor_type, _zone) in SENSORS.items():
            topics = (
                rf"^(event\.{re.escape(sensor_type)}\..+"
                rf"|sensor\.heartbeat\.{re.escape(sensor_id)})$"
            )
            for path, body in (
                (f"users/{sensor_id}", {"password": password, "tags": ""}),
                (
                    f"permissions/%2F/{sensor_id}",
                    {"configure": "^$", "write": r"^threatnet\.events$", "read": "^$"},
                ),
                (
                    f"topic-permissions/%2F/{sensor_id}",
                    {"exchange": mq.EVENTS_EXCHANGE, "write": topics, "read": "^$"},
                ),
            ):
                client.put(f"/api/{path}", json=body).raise_for_status()
    return password


@pytest.fixture
async def engine(sensor_password: str) -> AsyncIterator[Engine]:
    """A running engine on a fresh Redis database with the lab sensors registered ACTIVE."""
    redis = Redis.from_url(REDIS)
    await redis.flushdb()
    for sensor_id, (sensor_type, zone) in SENSORS.items():
        await redis.hset(
            f"sensor:{sensor_id}",
            mapping={"sensor_type": sensor_type, "zone": zone, "status": "ACTIVE"},
        )
    await redis.aclose()

    settings = Settings(
        rabbitmq_url=RABBIT,
        redis_url=REDIS,
        policy_file=ROOT / "policy" / "policy.yaml",
        policy_reload_interval_s=60,
        instance_id="engine-it",
        raw_events_max_length=1000,
        dedup_ttl_s=600,
    )
    eng = Engine(settings)
    stop = asyncio.Event()
    task = asyncio.create_task(eng.run(stop))
    await _until(lambda: _ready(eng), "engine did not start consuming")
    async with await aio_pika.connect(RABBIT) as admin:
        channel = await admin.channel()
        for queue in (mq.RAW_EVENTS_QUEUE, mq.ACTIONS_QUEUE, f"{mq.RAW_EVENTS_QUEUE}.dlq"):
            await (await channel.get_queue(queue)).purge()
    yield eng
    stop.set()
    await asyncio.wait_for(task, TIMEOUT_S)


async def _ready(eng: Engine) -> bool:
    return eng.topology is not None


async def _until(check: Callable[[], Awaitable[bool]], message: str) -> None:
    deadline = asyncio.get_running_loop().time() + TIMEOUT_S
    while not await check():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError(message)
        await asyncio.sleep(0.05)


async def _next_dead_letter(channel: aio_pika.abc.AbstractChannel) -> AbstractIncomingMessage:
    """The next message in `raw-events.dlq`, waiting for it. `Queue.get(timeout=...)` does not
    wait for a message (its timeout is for the call), and the engine dead-letters a rejected
    event only after it has published the alert, so an immediate get can find the queue empty."""
    dlq = await channel.get_queue(f"{mq.RAW_EVENTS_QUEUE}.dlq")
    found: list[AbstractIncomingMessage] = []

    async def arrived() -> bool:
        message = await dlq.get(fail=False)
        if message is not None:
            found.append(message)
        return bool(found)

    await _until(arrived, "no message reached raw-events.dlq")
    return found[0]


def _event(sensor_id: str, event_type: str, **overrides: Any) -> RawEvent:
    sensor_type, _zone = SENSORS[sensor_id]
    data: dict[str, Any] = {
        "sensor_id": sensor_id,
        "sensor_type": sensor_type,
        "timestamp": datetime.now(UTC),
        "src_ip": ATTACKER,
        "src_port": 51234,
        "dst_port": 80 if sensor_type == "honeypot_http" else 22,
        "event_type": event_type,
        "details": LOGIN if event_type.startswith("login") else {},
    }
    return RawEvent.model_validate(data | overrides)


async def _publish_as(
    sensor_id: str,
    password: str,
    body: RawEvent | bytes,
    *,
    routing_key: str | None = None,
    user_id: str | None = None,
) -> None:
    """Publish like a sensor agent: own user, AMQP user_id, publisher confirms."""
    sensor_type, _zone = SENSORS[sensor_id]
    if routing_key is None:
        event_type = body.event_type if isinstance(body, RawEvent) else "login_failed"
        routing_key = mq.event_routing_key(sensor_type, event_type)
    async with await aio_pika.connect(_sensor_url(sensor_id, password)) as connection:
        channel = await connection.channel(publisher_confirms=True)
        exchange = await channel.get_exchange(mq.EVENTS_EXCHANGE, ensure=False)
        if isinstance(body, RawEvent):
            message = mq.message(body, user_id=user_id or sensor_id)
        else:
            message = aio_pika.Message(body=body, user_id=user_id or sensor_id)
        await exchange.publish(message, routing_key=routing_key)


class _Listener:
    """Collects what the engine publishes on a fanout exchange."""

    def __init__(self) -> None:
        self.messages: list[dict[str, Any]] = []

    async def __call__(self, message: AbstractIncomingMessage) -> None:
        async with message.process():
            self.messages.append(json.loads(message.body))


async def _listen(channel: aio_pika.abc.AbstractChannel, exchange_name: str) -> _Listener:
    exchange = await channel.get_exchange(exchange_name, ensure=False)
    queue = await channel.declare_queue(exclusive=True, auto_delete=True)
    await queue.bind(exchange)
    listener = _Listener()
    await queue.consume(listener)
    return listener


async def test_brute_force_through_the_broker_ends_in_one_block_command(
    engine: Engine, sensor_password: str
) -> None:  # UC-02, NFR-08
    scenario = [
        ("ssh-01", "login_failed"),
        ("ssh-01", "login_failed"),
        ("ssh-01", "login_success"),
        ("ssh-02", "login_failed"),
        ("ssh-02", "command"),
        ("http-01", "http_exploit_attempt"),
    ]
    async with await aio_pika.connect(RABBIT) as admin:
        channel = await admin.channel()
        decisions = await _listen(channel, mq.DECISIONS_EXCHANGE)
        for sensor_id, event_type in scenario:
            event = _event(sensor_id, event_type)
            await _publish_as(sensor_id, sensor_password, event)

            async def processed(event: RawEvent = event) -> bool:
                return bool(await engine.processed.is_processed(event.event_id))

            await _until(processed, f"{sensor_id} {event_type} was not processed")

        async def five_decisions() -> bool:
            return len(decisions.messages) >= 5

        await _until(five_decisions, "expected five decisions")
        # No enrichment yet (#88): reputation is excluded and the weights are renormalized.
        # The command (5th event) changes no open item: one entry per IP (Section 13.4).
        assert [(d["score"], d["outcome"]) for d in decisions.messages] == [
            (14, "MONITOR"),
            (15, "MONITOR"),
            (43, "MONITOR"),
            (66, "PENDING_APPROVAL"),
            (88, "AUTO_BLOCK"),
        ]
        actions = await channel.get_queue(mq.ACTIONS_QUEUE)
        command = await actions.get(timeout=TIMEOUT_S)
        await command.ack()
        body = json.loads(command.body)
        assert (body["action"], body["ip"], body["ttl_seconds"], body["actor"]) == (
            "BLOCK",
            ATTACKER,
            3600,
            "system",
        )
        assert body["decision_id"] == decisions.messages[-1]["decision_id"]  # action → decision
        assert await actions.get(fail=False) is None  # exactly one command


async def test_broker_rejects_a_forged_user_id(
    engine: Engine, sensor_password: str
) -> None:  # T-12, Section 12.2
    with pytest.raises(aio_pika.exceptions.AMQPError):
        await _publish_as(
            "ssh-01", sensor_password, _event("ssh-01", "login_failed"), user_id="ssh-02"
        )


async def test_broker_refuses_a_routing_key_of_another_sensor_type(
    engine: Engine, sensor_password: str
) -> None:  # T-01, Section 12.2: topic authorization
    with pytest.raises(aio_pika.exceptions.AMQPError):
        await _publish_as(
            "ssh-01",
            sensor_password,
            _event("ssh-01", "http_probe"),
            routing_key=mq.event_routing_key("honeypot_http", "http_probe"),
        )


async def test_body_impersonation_is_rejected_with_a_security_alert(
    engine: Engine, sensor_password: str
) -> None:  # T-12: the body names ssh-02, the connection is ssh-01
    async with await aio_pika.connect(RABBIT) as admin:
        channel = await admin.channel()
        alerts = await _listen(channel, mq.ALERTS_EXCHANGE)
        await _publish_as("ssh-01", sensor_password, _event("ssh-02", "login_failed"))

        async def alerted() -> bool:
            return bool(alerts.messages)

        await _until(alerted, "no security alert")
        alert = alerts.messages[0]
        assert (alert["type"], alert["severity"], alert["details"]["reason"]) == (
            "event_rejected",
            "high",
            "user_id_mismatch",
        )
        dead = await _next_dead_letter(channel)
        assert json.loads(dead.body)["sensor_id"] == "ssh-02"
        await dead.ack()


async def test_invalid_message_goes_to_the_dead_letter_queue(
    engine: Engine, sensor_password: str
) -> None:  # Section 11: invalid -> DLQ at once
    await _publish_as("ssh-01", sensor_password, b'{"not": "an event"}')
    async with await aio_pika.connect(RABBIT) as admin:
        channel = await admin.channel()
        message = await _next_dead_letter(channel)
        assert json.loads(message.body) == {"not": "an event"}
        await message.ack()
