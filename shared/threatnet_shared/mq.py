"""RabbitMQ helpers (PROJECT_SPEC Section 11, ADR-002, ADR-003).

Rules: persistent messages (delivery_mode=2); publisher confirms (a publish returns only after
the broker accepted it, and raises otherwise); manual ack; prefetch 20; poison messages go to a
`*.dlq` queue after 3 failed attempts; the AMQP `user_id` is set on every sensor message and the
broker checks it against the connection user (Section 12.2).

The work queues (`raw-events`, `actions`) are quorum queues: they are durable like classic
queues and count deliveries, which gives the "DLQ after 3 attempts" rule (`x-delivery-limit`)
without application bookkeeping. `raw-events` is bounded with `reject-publish` (ADR-016).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import aio_pika
from aio_pika.abc import (
    AbstractChannel,
    AbstractExchange,
    AbstractQueue,
    AbstractRobustConnection,
)
from pydantic import BaseModel

EVENTS_EXCHANGE = (
    "threatnet.events"  # topic; event.<sensor_type>.<event_type>, sensor.heartbeat.<id>
)
DECISIONS_EXCHANGE = "decisions"  # fanout, live panel feed
ALERTS_EXCHANGE = "alerts"  # fanout
CONFIG_RELOAD_EXCHANGE = "config.reload"  # fanout, every engine instance
RAW_EVENTS_QUEUE = "raw-events"
ACTIONS_QUEUE = "actions"
HEARTBEATS_QUEUE = "sensor-heartbeats"
DELIVERY_LIMIT = 3  # Section 11: to the DLQ after 3 failed attempts
PREFETCH = 20  # Section 11


@dataclass(frozen=True)
class Topology:
    default: AbstractExchange  # routes by queue name, used for the `actions` work queue
    events: AbstractExchange
    decisions: AbstractExchange
    alerts: AbstractExchange
    config_reload: AbstractExchange
    raw_events: AbstractQueue
    actions: AbstractQueue
    heartbeats: AbstractQueue


async def connect(url: str) -> AbstractRobustConnection:
    """A connection that reconnects with backoff after a broker outage (Section 21)."""
    return await aio_pika.connect_robust(url)


def _work_queue_args(name: str, max_length: int | None = None) -> dict[str, Any]:
    args: dict[str, Any] = {
        "x-queue-type": "quorum",
        "x-delivery-limit": DELIVERY_LIMIT,
        "x-dead-letter-exchange": "",
        "x-dead-letter-routing-key": f"{name}.dlq",
    }
    if max_length is not None:
        args["x-max-length"] = max_length
        args["x-overflow"] = "reject-publish"  # the sensor agent switches to its buffer (ADR-016)
    return args


async def declare_topology(channel: AbstractChannel, *, raw_events_max_length: int) -> Topology:
    """Exchanges and queues of Section 11. Declaring is idempotent; the engine does it at start."""
    events = await channel.declare_exchange(
        EVENTS_EXCHANGE, aio_pika.ExchangeType.TOPIC, durable=True
    )
    decisions = await channel.declare_exchange(
        DECISIONS_EXCHANGE, aio_pika.ExchangeType.FANOUT, durable=True
    )
    alerts = await channel.declare_exchange(
        ALERTS_EXCHANGE, aio_pika.ExchangeType.FANOUT, durable=True
    )
    config_reload = await channel.declare_exchange(
        CONFIG_RELOAD_EXCHANGE, aio_pika.ExchangeType.FANOUT, durable=True
    )
    for dlq in (f"{RAW_EVENTS_QUEUE}.dlq", f"{ACTIONS_QUEUE}.dlq"):
        await channel.declare_queue(dlq, durable=True)
    raw_events = await channel.declare_queue(
        RAW_EVENTS_QUEUE,
        durable=True,
        arguments=_work_queue_args(RAW_EVENTS_QUEUE, raw_events_max_length),
    )
    await raw_events.bind(events, routing_key="event.#")
    actions = await channel.declare_queue(
        ACTIONS_QUEUE, durable=True, arguments=_work_queue_args(ACTIONS_QUEUE)
    )
    heartbeats = await channel.declare_queue(HEARTBEATS_QUEUE, durable=True)
    await heartbeats.bind(events, routing_key="sensor.heartbeat.*")
    return Topology(
        channel.default_exchange,
        events,
        decisions,
        alerts,
        config_reload,
        raw_events,
        actions,
        heartbeats,
    )


def message(model: BaseModel, *, user_id: str | None = None, **headers: Any) -> aio_pika.Message:
    """A persistent JSON message; `user_id` is verified by the broker (Section 12.2)."""
    return aio_pika.Message(
        body=model.model_dump_json().encode(),
        content_type="application/json",
        delivery_mode=aio_pika.DeliveryMode.PERSISTENT,
        user_id=user_id,
        headers=headers or None,
    )


async def publish(
    exchange: AbstractExchange,
    model: BaseModel,
    *,
    routing_key: str = "",
    user_id: str | None = None,
) -> None:
    """Publish and wait for the broker's confirm; raises if the broker rejects it (Section 11)."""
    await exchange.publish(message(model, user_id=user_id), routing_key=routing_key)


def event_routing_key(sensor_type: str, event_type: str) -> str:
    return f"event.{sensor_type}.{event_type}"


def heartbeat_routing_key(sensor_id: str) -> str:
    return f"sensor.heartbeat.{sensor_id}"
