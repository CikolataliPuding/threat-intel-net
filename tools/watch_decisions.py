"""Live view of the engine's decisions and alerts until the panel exists (Section 16, #66/#67).

    python tools/watch_decisions.py

Binds a temporary queue to the `decisions` and `alerts` fanout exchanges (Section 11) and prints
one line per message with the score breakdown, so every decision shows why it was made (NFR-08).
"""

from __future__ import annotations

import asyncio
import json
import sys

import aio_pika
from _lab import amqp_url, engine_credentials, read_env
from threatnet_shared import mq

COLOURS = {
    "AUTO_BLOCK": "\033[91m",
    "PENDING_APPROVAL": "\033[93m",
    "ALERT": "\033[95m",
    "MONITOR": "\033[92m",
}
RESET = "\033[0m"


def describe(payload: dict[str, object]) -> str:
    if "outcome" in payload:
        b = payload["breakdown"]
        assert isinstance(b, dict)
        outcome = str(payload["outcome"])
        rep = "-" if b.get("reputation") is None else b["reputation"]
        return (
            f"{COLOURS.get(outcome, '')}{outcome:<16}{RESET} {payload['ip']:<15} "
            f"score {payload['score']:>3}  "
            f"(behaviour {b['behavior']}, reputation {rep}, spread {b['spread']}, "
            f"bonus {b['repeat_offender_bonus']}, confidence {b['source_confidence']})  "
            f"reason {payload['reason']}  ttl {payload.get('ttl_seconds') or '-'}  "
            f"policy v{payload['policy_version']}"
        )
    return f"{COLOURS['ALERT']}ALERT{RESET} {payload.get('severity')} {payload.get('type')} -> {payload.get('target')} {payload.get('details')}"


async def main() -> int:
    user, password = engine_credentials(read_env())
    connection = await aio_pika.connect_robust(amqp_url(user, password))
    async with connection:
        channel = await connection.channel()
        queue = await channel.declare_queue(exclusive=True, auto_delete=True)
        for name in (mq.DECISIONS_EXCHANGE, mq.ALERTS_EXCHANGE):
            await queue.bind(await channel.get_exchange(name, ensure=False))
        sys.stdout.write("watching decisions and alerts (Ctrl+C to stop)\n")
        async with queue.iterator() as messages:
            async for message in messages:
                async with message.process():
                    sys.stdout.write(describe(json.loads(message.body)) + "\n")
                    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except KeyboardInterrupt:
        sys.exit(0)
