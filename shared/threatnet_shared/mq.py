"""RabbitMQ yardımcıları (PROJECT_SPEC Bölüm 11).

Kurallar: kalıcı mesaj (delivery_mode=2), publisher confirms, manuel ack,
prefetch=20, 3 denemeden sonra DLQ.
TODO(spec: Bölüm 11) aio-pika ile uygula.
"""
from __future__ import annotations

from typing import Any


async def publish(routing_key: str, body: dict[str, Any], *, exchange: str) -> None:
    raise NotImplementedError("TODO(spec: Bölüm 11)")


async def consume(queue: str, handler: Any, *, prefetch: int = 20) -> None:
    raise NotImplementedError("TODO(spec: Bölüm 11)")
