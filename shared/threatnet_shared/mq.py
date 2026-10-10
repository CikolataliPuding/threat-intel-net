"""RabbitMQ helpers (PROJECT_SPEC Section 11).

Rules: persistent messages (delivery_mode=2), publisher confirms, manual ack,
prefetch=20, DLQ after 3 attempts, AMQP user_id set on every message (Section 12.2).
TODO(spec: Section 11) implement with aio-pika.
"""

from __future__ import annotations

from typing import Any


async def publish(routing_key: str, body: dict[str, Any], *, exchange: str) -> None:
    raise NotImplementedError("TODO(spec: Section 11)")


async def consume(queue: str, handler: Any, *, prefetch: int = 20) -> None:
    raise NotImplementedError("TODO(spec: Section 11)")
