"""What the action agent writes and reads (PROJECT_SPEC Sections 14, 15).

Every result is written in ONE transaction: the `actions` row, the indicator state, an alert row
if needed, and the audit row (ADR-014). `command_id` is the primary key of `actions`, so a
redelivered command is recognised (Section 11 idempotency).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from threatnet_engine.persistence import audit
from threatnet_engine.persistence.models import ActionRow, Alert, Indicator
from threatnet_shared.enums import IndicatorState
from threatnet_shared.schemas import BlockCommand


@dataclass(frozen=True)
class AlertSpec:
    severity: str  # low | medium | high | critical
    type: str
    target: str | None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ActionRecord:
    command: BlockCommand
    status: str  # executed | failed | skipped_whitelisted
    attempts: int
    created_at: datetime
    error: str | None = None
    executed_at: datetime | None = None
    expires_at: datetime | None = None
    indicator_state: IndicatorState | None = None
    alert: AlertSpec | None = None


@dataclass(frozen=True)
class ActiveBlock:
    ip: str
    expires_at: datetime


class ActionStore(Protocol):
    async def seen(self, command_id: UUID) -> bool: ...

    async def record(self, rec: ActionRecord) -> bool:
        """False if another delivery of the same command was recorded first."""

    async def is_whitelisted(self, ip: str) -> bool: ...

    async def active_blocks(self, now: datetime) -> list[ActiveBlock]: ...

    async def expire_due(self, now: datetime) -> list[str]:
        """Moves BLOCKED indicators whose last block has expired to EXPIRED; returns their IPs."""

    async def record_reapply(
        self, blocks: list[ActiveBlock], boot_id: str, now: datetime, alert: AlertSpec | None
    ) -> None: ...


def audit_action(rec: ActionRecord) -> str:
    action = rec.command.action.value
    return action if rec.status == "executed" else f"{action}_{rec.status.upper()}"


_ACTIVE_BLOCKS = text("""
    SELECT host(a.ip) AS ip, max(a.expires_at) AS expires_at
    FROM actions a
    WHERE a.action = 'BLOCK' AND a.status = 'executed' AND a.expires_at > :now
      AND NOT EXISTS (
        SELECT 1 FROM actions u
        WHERE u.ip = a.ip AND u.action = 'UNBLOCK' AND u.status = 'executed'
          AND u.executed_at >= a.executed_at)
    GROUP BY a.ip
    """)

_DUE_FOR_EXPIRY = text("""
    SELECT host(i.ip) AS ip
    FROM indicators i
    WHERE i.state = 'BLOCKED'
      AND EXISTS (
        SELECT 1 FROM actions a
        WHERE a.ip = i.ip AND a.action = 'BLOCK' AND a.status = 'executed')
      AND NOT EXISTS (
        SELECT 1 FROM actions a
        WHERE a.ip = i.ip AND a.action = 'BLOCK' AND a.status = 'executed'
          AND a.expires_at > :now)
    FOR UPDATE OF i SKIP LOCKED
    """)


class SqlActionStore:
    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def seen(self, command_id: UUID) -> bool:
        async with self._sessions() as session:
            return await session.get(ActionRow, command_id) is not None

    async def is_whitelisted(self, ip: str) -> bool:
        async with self._sessions() as session:
            row = await session.execute(
                text("SELECT 1 FROM whitelist WHERE cidr >>= CAST(:ip AS inet) LIMIT 1"),
                {"ip": ip},
            )
            return row.first() is not None

    async def record(self, rec: ActionRecord) -> bool:
        cmd = rec.command
        async with self._sessions() as session, session.begin():
            inserted = await session.execute(
                pg_insert(ActionRow)
                .values(
                    command_id=cmd.command_id,
                    decision_id=cmd.decision_id,
                    ip=cmd.ip,
                    action=cmd.action.value,
                    actor=cmd.actor,
                    status=rec.status,
                    ttl_seconds=cmd.ttl_seconds,
                    attempts=rec.attempts,
                    error=rec.error,
                    created_at=rec.created_at,
                    executed_at=rec.executed_at,
                    expires_at=rec.expires_at,
                )
                .on_conflict_do_nothing(index_elements=["command_id"])
                .returning(ActionRow.command_id)
            )
            if inserted.first() is None:
                return False
            if rec.indicator_state is not None:
                await self._set_indicator(session, cmd.ip, rec.indicator_state, rec.created_at)
            if rec.alert is not None:
                session.add(_alert_row(rec.alert, rec.created_at))
            await audit.append(
                session,
                actor=cmd.actor,
                action=audit_action(rec),
                target=cmd.ip,
                payload={
                    "command_id": cmd.command_id,
                    "decision_id": cmd.decision_id,
                    "ttl_seconds": cmd.ttl_seconds,
                    "attempts": rec.attempts,
                    "error": rec.error,
                    "expires_at": rec.expires_at,
                },
                now=rec.executed_at or rec.created_at,
            )
        return True

    @staticmethod
    async def _set_indicator(
        session: AsyncSession, ip: str, state: IndicatorState, now: datetime
    ) -> None:
        blocked = state == IndicatorState.BLOCKED
        update: dict[str, Any] = {"state": state.value}
        if blocked:  # block_count drives the escalating TTL (ADR-005)
            update["block_count"] = Indicator.block_count + 1
        await session.execute(
            pg_insert(Indicator)
            .values(
                ip=ip,
                state=state.value,
                current_score=0,
                first_seen=now,
                last_seen=now,
                block_count=1 if blocked else 0,
            )
            .on_conflict_do_update(index_elements=["ip"], set_=update)
        )

    async def active_blocks(self, now: datetime) -> list[ActiveBlock]:
        async with self._sessions() as session:
            rows = await session.execute(_ACTIVE_BLOCKS, {"now": now})
            return [ActiveBlock(r.ip, r.expires_at) for r in rows]

    async def expire_due(self, now: datetime) -> list[str]:
        async with self._sessions() as session, session.begin():
            ips = [r.ip for r in await session.execute(_DUE_FOR_EXPIRY, {"now": now})]
            for ip in ips:
                await session.execute(
                    text("UPDATE indicators SET state = 'EXPIRED' WHERE ip = CAST(:ip AS inet)"),
                    {"ip": ip},
                )
                await audit.append(
                    session, actor="system", action="EXPIRE", target=ip, payload={}, now=now
                )
        return ips

    async def record_reapply(
        self, blocks: list[ActiveBlock], boot_id: str, now: datetime, alert: AlertSpec | None
    ) -> None:
        async with self._sessions() as session, session.begin():
            if alert is not None:
                session.add(_alert_row(alert, now))
            await audit.append(
                session,
                actor="system",
                action="REAPPLY",
                target="gateway",
                payload={"boot_id": boot_id, "ips": [b.ip for b in blocks], "count": len(blocks)},
                now=now,
            )


def _alert_row(alert: AlertSpec, now: datetime) -> Alert:
    return Alert(
        ts=now,
        severity=alert.severity,
        type=alert.type,
        target=alert.target,
        details=audit.normalize_payload(alert.details),
    )
