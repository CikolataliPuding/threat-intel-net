"""Action agent entry point (PROJECT_SPEC Section 14).

Consumes the `actions` queue through the shared MQ helpers (manual ack after the database
write, Section 11) and runs two periodic jobs: the EXPIRED sweep and the gateway reconciliation.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import httpx
from threatnet_engine.persistence.db import make_engine, make_sessionmaker
from threatnet_shared import mq
from threatnet_shared.enums import EXCHANGE_ALERTS, QUEUE_ACTIONS
from threatnet_shared.logging import setup
from threatnet_shared.schemas import BlockCommand

from .agent import ActionAgent
from .firewall import build_firewall
from .store import AlertSpec, SqlActionStore
from .whitelist import PolicyFileWhitelist, Whitelist

log = setup("action-agent")


class MqAlertPublisher:
    async def publish(self, alert: AlertSpec) -> None:
        body = {
            "ts": datetime.now(UTC).isoformat(),
            "severity": alert.severity,
            "type": alert.type,
            "target": alert.target,
            "details": alert.details,
            "source": "action-agent",
        }
        await mq.publish(f"alert.{alert.type}", body, exchange=EXCHANGE_ALERTS)


async def _every(seconds: float, job: Callable[[], Awaitable[Any]]) -> None:
    while True:
        try:
            await job()
        except Exception:
            log.exception("periodic job failed", extra={"extra_fields": {"job": job.__name__}})
        await asyncio.sleep(seconds)


async def main() -> None:
    env = os.environ
    engine = make_engine()
    async with httpx.AsyncClient(timeout=3) as client:
        store = SqlActionStore(make_sessionmaker(engine))
        agent = ActionAgent(
            firewall=build_firewall(env, client),
            store=store,
            whitelist=Whitelist(
                PolicyFileWhitelist(env.get("POLICY_FILE", "/etc/threatnet/policy.yaml")),
                store.is_whitelisted,
            ),
            publisher=MqAlertPublisher(),
            now=lambda: datetime.now(UTC),
        )

        async def on_message(body: dict[str, Any]) -> None:
            await agent.handle(BlockCommand.model_validate(body))

        await agent.reconcile()
        jobs = [
            asyncio.create_task(
                _every(float(env.get("EXPIRY_SWEEP_INTERVAL_S", "30")), agent.sweep_expired)
            ),
            asyncio.create_task(
                _every(float(env.get("GATEWAY_CHECK_INTERVAL_S", "10")), agent.reconcile)
            ),
        ]
        try:
            await mq.consume(QUEUE_ACTIONS, on_message)
        finally:
            for job in jobs:
                job.cancel()
            await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
