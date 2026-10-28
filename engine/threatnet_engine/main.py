"""Engine entry point (PROJECT_SPEC Sections 13, 17.3, 18.4, 21).

Stateless; two instances consume the same queue (ADR-012).
Per message: validate -> normalize -> pipeline -> record -> publish -> ack.
Order: WRITE FIRST, THEN PUBLISH, ACK LAST (Section 13.5).
- invalid message or rejected event: to the DLQ at once (no retry can fix it), alert if security;
- any other failure: no ack, the message is redelivered; after 3 attempts it goes to the DLQ.
SIGTERM: stop consuming, finish in-flight messages (at most 20 s), exit (Section 18.4).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from aio_pika.abc import AbstractIncomingMessage
from pydantic import ValidationError
from redis.asyncio import Redis
from threatnet_shared import mq
from threatnet_shared.enums import ActionType, Outcome
from threatnet_shared.logging import bind, setup
from threatnet_shared.schemas import Alert, BlockCommand, Decision, PolicyConfig, RawEvent

from .clock import Clock, system_clock
from .config.policy import PolicyStore, ReloadOutcome
from .decide.policy import DecisionMaker
from .normalize.normalizer import EventRejected, Normalizer
from .pipeline import Pipeline
from .score.strategies.weighted import Scorer, WeightedScoringStrategy
from .state.redis_store import (
    RedisDynamicWhitelist,
    RedisIndicatorStore,
    RedisProcessedEvents,
    RedisSensorRegistry,
    RedisWindowStore,
)

log = logging.getLogger("engine")
SHUTDOWN_GRACE_S = 20  # Section 18.4


@dataclass(frozen=True)
class Settings:
    """Environment variables (Section 17.1)."""

    rabbitmq_url: str
    redis_url: str
    policy_file: Path
    policy_reload_interval_s: float
    instance_id: str
    raw_events_max_length: int
    dedup_ttl_s: int

    @classmethod
    def from_env(cls) -> Settings:
        env = os.environ
        return cls(
            rabbitmq_url=env["RABBITMQ_URL"],
            redis_url=env["REDIS_URL"],
            policy_file=Path(env.get("POLICY_FILE", "/etc/threatnet/policy.yaml")),
            policy_reload_interval_s=float(env.get("POLICY_RELOAD_INTERVAL_S", "5")),
            instance_id=env.get("ENGINE_INSTANCE_ID", "engine"),
            raw_events_max_length=int(env.get("RAW_EVENTS_MAX_LENGTH", "100000")),
            dedup_ttl_s=int(env.get("ENGINE_DEDUP_TTL_S", "86400")),
        )


class Engine:
    def __init__(
        self, settings: Settings, clock: Clock = system_clock, redis: Redis | None = None
    ) -> None:
        self.settings = settings
        self.clock = clock
        self.policy_store = PolicyStore(settings.policy_file)
        self.redis = redis if redis is not None else Redis.from_url(settings.redis_url)
        self.windows = RedisWindowStore(self.redis, self.current_policy, clock)
        self.processed = RedisProcessedEvents(self.redis, settings.dedup_ttl_s)
        self.indicators = RedisIndicatorStore(self.redis)
        self.normalizer = Normalizer(
            self.current_policy,
            RedisSensorRegistry(self.redis),
            self.processed,
            RedisDynamicWhitelist(self.redis),
            self.windows,
            self.indicators,
            clock,
        )
        # The Enricher (ADR-006, #88) plugs in between Normalizer and Scorer.
        self.pipeline = Pipeline([Scorer(WeightedScoringStrategy()), DecisionMaker(clock)])
        self.topology: mq.Topology | None = None
        self._in_flight = 0

    def current_policy(self) -> PolicyConfig:
        """Read per event, so a reload takes effect for the next event (Section 17.3)."""
        return self.policy_store.current.config

    async def handle(self, message: AbstractIncomingMessage) -> None:
        assert self.topology is not None
        self._in_flight += 1
        try:
            try:
                raw = RawEvent.model_validate_json(message.body)
            except ValidationError as exc:
                log.warning(
                    "invalid message to DLQ", extra={"extra_fields": {"error": str(exc)[:300]}}
                )
                await message.reject(requeue=False)
                return
            bind(event_id=raw.event_id, sensor_id=raw.sensor_id, ip=raw.src_ip)
            try:
                ctx = await self.normalizer.normalize(raw, amqp_user_id=message.user_id)
            except EventRejected as exc:
                await self._alert("event_rejected", raw.sensor_id, exc.reason, exc.security_alert)
                await message.reject(requeue=False)
                return
            if ctx is None:  # duplicate: silently acked (Section 11)
                await message.ack()
                return
            started = time.perf_counter()
            ctx = await self.pipeline.run(ctx)
            decision = ctx.decision if ctx else None
            if decision is not None:
                await self.indicators.record(decision)  # write first (INTERIM store, #87)
                await self._publish(decision)  # then publish
            await self.processed.mark(raw.event_id)
            await message.ack()  # ack last
            self._log_result(
                decision, ctx.breakdown.total if ctx and ctx.breakdown else None, started
            )
        except Exception:
            log.exception("processing failed; message will be redelivered")
            await message.nack(requeue=True)  # x-delivery-limit sends it to the DLQ after 3
        finally:
            self._in_flight -= 1

    async def _publish(self, decision: Decision) -> None:
        assert self.topology is not None
        await mq.publish(self.topology.decisions, decision)
        if decision.outcome == Outcome.AUTO_BLOCK:
            command = BlockCommand(
                action=ActionType.BLOCK,
                ip=decision.ip,
                ttl_seconds=decision.ttl_seconds,
                decision_id=decision.decision_id,
            )
            await mq.publish(self.topology.default, command, routing_key=mq.ACTIONS_QUEUE)
        if decision.outcome == Outcome.ALERT:
            alert = Alert(
                ts=decision.created_at,
                severity="high",
                type="internal_zone",
                target=decision.ip,
                details={"decision_id": str(decision.decision_id), "score": decision.score},
            )
            await mq.publish(self.topology.alerts, alert)

    async def _alert(self, kind: str, target: str, reason: str, security: bool) -> None:
        log.warning(
            kind.replace("_", " "),
            extra={"extra_fields": {"reason": reason, "security_alert": security}},
        )
        if self.topology is not None:
            alert = Alert(
                ts=datetime.fromtimestamp(self.clock(), UTC),
                severity="high" if security else "medium",
                type=kind,
                target=target,
                details={"reason": reason},
            )
            await mq.publish(self.topology.alerts, alert)

    def _log_result(self, decision: Decision | None, score: int | None, started: float) -> None:
        fields = {
            "stage": "decision",
            "score": score,
            "outcome": decision.outcome.value if decision else "none",
            "duration_ms": round((time.perf_counter() - started) * 1000, 1),
            "policy_version": self.policy_store.current.version,
        }
        if decision:
            fields["decision_id"] = str(decision.decision_id)
            fields["reason"] = decision.reason
        log.info("event processed", extra={"extra_fields": fields})

    async def watch_policy(self) -> None:
        """Poll the file (Section 17.3 rule 1); invalid or stale files keep the old policy."""
        while True:
            await asyncio.sleep(self.settings.policy_reload_interval_s)
            result = self.policy_store.reload_if_changed()
            if result.outcome in {ReloadOutcome.INVALID, ReloadOutcome.VERSION_NOT_INCREASED}:
                await self._alert("invalid_policy", "policy.yaml", result.error or "", True)

    async def run(self, stop: asyncio.Event | None = None) -> None:
        """Consume until SIGTERM/SIGINT, or until `stop` is set (tests)."""
        connection = await mq.connect(self.settings.rabbitmq_url)
        async with connection:
            channel = await connection.channel(publisher_confirms=True)
            await channel.set_qos(prefetch_count=mq.PREFETCH)
            self.topology = await mq.declare_topology(
                channel, raw_events_max_length=self.settings.raw_events_max_length
            )
            reload_queue = await channel.declare_queue(exclusive=True, auto_delete=True)
            await reload_queue.bind(self.topology.config_reload)
            await reload_queue.consume(self._on_reload)
            tag = await self.topology.raw_events.consume(self.handle)
            log.info("engine consuming", extra={"extra_fields": {"queue": mq.RAW_EVENTS_QUEUE}})

            if stop is None:
                stop = asyncio.Event()
                loop = asyncio.get_running_loop()
                for sig in (signal.SIGTERM, signal.SIGINT):
                    with contextlib.suppress(NotImplementedError):  # not available on Windows
                        loop.add_signal_handler(sig, stop.set)
            watcher = asyncio.create_task(self.watch_policy())
            await stop.wait()

            log.info("shutting down: no new messages, finishing in-flight ones")
            await self.topology.raw_events.cancel(tag)  # basic_cancel (Section 18.4)
            deadline = time.monotonic() + SHUTDOWN_GRACE_S
            while self._in_flight and time.monotonic() < deadline:
                await asyncio.sleep(0.1)
            watcher.cancel()
        await self.redis.aclose()
        log.info("engine stopped")

    async def _on_reload(self, message: AbstractIncomingMessage) -> None:
        async with message.process():
            result = self.policy_store.reload()
            log.info("config.reload received", extra={"extra_fields": {"outcome": result.outcome}})


async def main() -> None:
    setup("engine")
    engine = Engine(Settings.from_env())
    await engine.run()


if __name__ == "__main__":
    asyncio.run(main())
