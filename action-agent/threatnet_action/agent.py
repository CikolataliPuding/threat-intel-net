"""Executes BlockCommands (PROJECT_SPEC Section 14, UC-02 steps 6–7, UC-09, Section 21).

- Idempotent: a command_id that is already recorded is acknowledged and ignored.
- Defence in depth: the whitelist is checked again before every BLOCK (T-11).
- Retries: 3 retries after 1, 2 and 4 s; then `failed`, indicator `BLOCK_FAILED` and a
  high-priority alert.
- The kernel ends a block (ipset timeout, ADR-005); `sweep_expired` only moves the indicator to
  `EXPIRED` so the panel is consistent.
- `reconcile` re-applies unexpired blocks with their remaining TTL whenever the gateway's boot id
  changes (gateway restart, Section 21) and once at startup.

Write first, then publish, ack last: `handle` returns after the database commit; the caller acks.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import math
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from typing import Protocol

from threatnet_shared.enums import ActionType, IndicatorState
from threatnet_shared.logging import bind
from threatnet_shared.schemas import BlockCommand

from .commands import FirewallCommand, from_message
from .firewall import FirewallAdapter, FirewallError
from .store import ActionRecord, ActionStore, AlertSpec
from .whitelist import Whitelist

log = logging.getLogger(__name__)

RETRY_DELAYS_S = (1, 2, 4)  # Sections 14 and 21: three retries, then failed

DUPLICATE = "duplicate"


class AlertPublisher(Protocol):
    async def publish(self, alert: AlertSpec) -> None: ...


class ActionAgent:
    def __init__(
        self,
        firewall: FirewallAdapter,
        store: ActionStore,
        whitelist: Whitelist,
        publisher: AlertPublisher,
        now: Callable[[], datetime],
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._firewall = firewall
        self._store = store
        self._whitelist = whitelist
        self._publisher = publisher
        self._now = now
        self._sleep = sleep
        self._boot_id: str | None = None

    async def handle(self, message: BlockCommand) -> str:
        """Returns the recorded status, or `duplicate`. Raises only if nothing was recorded."""
        bind(command_id=message.command_id, decision_id=message.decision_id, ip=message.ip)
        ipaddress.ip_address(message.ip)  # a malformed command is a poison message (-> DLQ)
        if await self._store.seen(message.command_id):
            log.info("duplicate command ignored")
            return DUPLICATE

        if message.action == ActionType.BLOCK:
            rec = await self._block(message)
        else:
            rec = await self._unblock(message)

        if not await self._store.record(rec):
            return DUPLICATE
        log.info(
            "command handled",
            extra={"extra_fields": {"status": rec.status, "attempts": rec.attempts}},
        )
        if rec.alert is not None:
            await self._publish(rec.alert)
        return rec.status

    async def _block(self, message: BlockCommand) -> ActionRecord:
        created = self._now()
        if await self._whitelist.contains(message.ip):
            log.error("BLOCK for a whitelisted IP refused; the engine has a bug (T-11)")
            return ActionRecord(
                message,
                "skipped_whitelisted",
                attempts=0,
                created_at=created,
                alert=AlertSpec(
                    "high",
                    "whitelisted_block_attempt",
                    message.ip,
                    {"command_id": message.command_id, "decision_id": message.decision_id},
                ),
            )
        try:
            command = from_message(message, self._firewall)
        except ValueError as exc:
            return self._failed(message, created, 0, str(exc))
        attempts, error = await self._execute(command)
        if error is not None:
            return self._failed(message, created, attempts, error)
        done = self._now()
        return ActionRecord(
            message,
            "executed",
            attempts=attempts,
            created_at=created,
            executed_at=done,
            expires_at=done + timedelta(seconds=message.ttl_seconds or 0),
            indicator_state=IndicatorState.BLOCKED,
        )

    async def _unblock(self, message: BlockCommand) -> ActionRecord:
        created = self._now()
        attempts, error = await self._execute(from_message(message, self._firewall))
        if error is not None:
            return ActionRecord(
                message,
                "failed",
                attempts=attempts,
                created_at=created,
                error=error,
                alert=AlertSpec("high", "UNBLOCK_FAILED", message.ip, {"error": error}),
            )
        # Manual removal: BLOCKED -> MONITORING (Section 24.3).
        return ActionRecord(
            message,
            "executed",
            attempts=attempts,
            created_at=created,
            executed_at=self._now(),
            indicator_state=IndicatorState.MONITORING,
        )

    @staticmethod
    def _failed(
        message: BlockCommand, created: datetime, attempts: int, error: str
    ) -> ActionRecord:
        log.error("block failed", extra={"extra_fields": {"attempts": attempts, "error": error}})
        return ActionRecord(
            message,
            "failed",
            attempts=attempts,
            created_at=created,
            error=error,
            indicator_state=IndicatorState.BLOCK_FAILED,
            alert=AlertSpec(
                "high",
                "BLOCK_FAILED",
                message.ip,
                {"command_id": message.command_id, "attempts": attempts, "error": error},
            ),
        )

    async def _execute(self, command: FirewallCommand) -> tuple[int, str | None]:
        error: str | None = None
        for attempt, delay in enumerate((0, *RETRY_DELAYS_S), start=1):
            if delay:
                await self._sleep(delay)
            try:
                await command.execute()
                return attempt, None
            except FirewallError as exc:
                error = str(exc)
                log.warning(
                    "firewall command failed",
                    extra={"extra_fields": {"attempt": attempt, "error": error}},
                )
        return len(RETRY_DELAYS_S) + 1, error

    async def _publish(self, alert: AlertSpec) -> None:
        try:
            await self._publisher.publish(alert)
        except Exception:
            log.exception("alert publish failed", extra={"extra_fields": {"type": alert.type}})

    async def sweep_expired(self) -> list[str]:
        ips = await self._store.expire_due(self._now())
        if ips:
            log.info("blocks expired", extra={"extra_fields": {"count": len(ips)}})
        return ips

    async def reconcile(self) -> int:
        """Re-applies active blocks after a gateway restart. Returns the number re-applied."""
        try:
            boot_id = await self._firewall.boot_id()
        except FirewallError as exc:
            log.warning("gateway not ready", extra={"extra_fields": {"error": str(exc)}})
            return 0
        if boot_id == self._boot_id:
            return 0
        now = self._now()
        blocks = await self._store.active_blocks(now)
        failed: list[str] = []
        for block in blocks:
            remaining = math.ceil((block.expires_at - now).total_seconds())
            if remaining <= 0:
                continue
            try:
                await self._firewall.block(block.ip, remaining)
            except FirewallError:
                failed.append(block.ip)
        restarted = self._boot_id is not None
        alert = None
        if restarted or failed:
            alert = AlertSpec(
                "high" if failed else "medium",
                "gateway_restarted" if restarted else "reapply_failed",
                "gateway",
                {"reapplied": len(blocks) - len(failed), "failed": failed, "boot_id": boot_id},
            )
        if blocks or alert is not None:
            await self._store.record_reapply(blocks, boot_id, now, alert)
        if alert is not None:
            await self._publish(alert)
        if not failed:
            self._boot_id = boot_id  # otherwise retried on the next check
        log.info(
            "gateway reconciled",
            extra={"extra_fields": {"reapplied": len(blocks) - len(failed), "failed": len(failed)}},
        )
        return len(blocks) - len(failed)
