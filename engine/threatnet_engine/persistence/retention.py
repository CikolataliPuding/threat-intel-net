"""Retention cleanup job (PROJECT_SPEC Section 20.3, decision #11).

Runs daily inside the engine. Both engine instances schedule it, but only the one that gets the
transaction-scoped advisory lock does the work; the other skips that run (ADR-012: no leader).

| Data                                   | Default | Action                       |
|----------------------------------------|---------|------------------------------|
| events                                 | 30 days | deleted                      |
| enrichments                            | 30 days | deleted                      |
| decisions (+ approvals by cascade)     | 1 year  | deleted                      |
| actions                                | 1 year  | deleted                      |
| indicators without activity            | 90 days | last octet masked (IPv6: /64)|
| audit_log                              | —       | never touched (ADR-014)      |

Periods come from `policy.yaml > retention` (Section 17.2). Every run writes one audit row.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from . import audit

log = logging.getLogger(__name__)

# Key of the advisory lock that elects the instance doing the run ("retentio" in ASCII).
RETENTION_LOCK_KEY = 0x726574656E74696F


@dataclass(frozen=True)
class RetentionPolicy:
    events_days: int = 30
    enrichments_days: int = 30
    decisions_days: int = 365
    actions_days: int = 365
    indicator_mask_days: int = 90

    @classmethod
    def from_policy(cls, retention: Mapping[str, Any]) -> RetentionPolicy:
        policy = cls(**{k: int(v) for k, v in retention.items()})
        if min(asdict(policy).values()) <= 0:
            raise ValueError("retention periods must be positive")
        return policy


@dataclass(frozen=True)
class RetentionReport:
    ran: bool
    deleted: dict[str, int] = field(default_factory=dict)
    masked_indicators: int = 0


# Masked form of an address: IPv4 -> x.y.z.0, IPv6 -> first 64 bits.
_MASKED = (
    "CASE family({ip}) WHEN 4 THEN set_masklen(network(set_masklen({ip}, 24))::inet, 32) "
    "ELSE set_masklen(network(set_masklen({ip}, 64))::inet, 128) END"
)

# Inactive indicators are deleted and re-inserted under their masked address; several addresses
# that mask to the same value are merged. Active states are never masked: a BLOCKED or pending
# indicator must keep its real address.
_MASK_INDICATORS = text(f"""
    WITH stale AS (
        DELETE FROM indicators i
        WHERE i.last_seen < :cutoff
          AND i.state NOT IN ('BLOCKED', 'BLOCK_FAILED', 'PENDING_APPROVAL', 'ALERTED')
          AND i.ip <> {_MASKED.format(ip="i.ip")}
        RETURNING {_MASKED.format(ip="i.ip")} AS ip, i.state, i.current_score,
                  i.first_seen, i.last_seen, i.block_count
    ),
    merged AS (
        SELECT ip,
               (array_agg(state ORDER BY last_seen DESC))[1] AS state,
               max(current_score) AS current_score,
               min(first_seen) AS first_seen,
               max(last_seen) AS last_seen,
               sum(block_count)::int AS block_count
        FROM stale GROUP BY ip
    ),
    upserted AS (
        INSERT INTO indicators (ip, state, current_score, first_seen, last_seen, block_count)
        SELECT ip, state, current_score, first_seen, last_seen, block_count FROM merged
        ON CONFLICT (ip) DO UPDATE SET
            first_seen = LEAST(indicators.first_seen, EXCLUDED.first_seen),
            last_seen = GREATEST(indicators.last_seen, EXCLUDED.last_seen),
            current_score = GREATEST(indicators.current_score, EXCLUDED.current_score),
            block_count = indicators.block_count + EXCLUDED.block_count
        RETURNING 1
    )
    SELECT (SELECT count(*) FROM stale) AS masked
    """)

_DELETES = (
    ("events", "DELETE FROM events WHERE ts < :cutoff", "events_days"),
    ("enrichments", "DELETE FROM enrichments WHERE created_at < :cutoff", "enrichments_days"),
    ("decisions", "DELETE FROM decisions WHERE created_at < :cutoff", "decisions_days"),
    ("actions", "DELETE FROM actions WHERE created_at < :cutoff", "actions_days"),
)


async def run_retention(
    sessions: async_sessionmaker[AsyncSession], policy: RetentionPolicy, now: datetime
) -> RetentionReport:
    async with sessions() as session, session.begin():
        locked = await session.scalar(
            text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": RETENTION_LOCK_KEY}
        )
        if not locked:
            log.info("retention skipped: another instance is running it")
            return RetentionReport(ran=False)

        deleted: dict[str, int] = {}
        for table, sql, period in _DELETES:
            cutoff = now - timedelta(days=getattr(policy, period))
            result = await session.execute(text(sql), {"cutoff": cutoff})
            deleted[table] = int(getattr(result, "rowcount", 0) or 0)

        mask_cutoff = now - timedelta(days=policy.indicator_mask_days)
        masked = int(await session.scalar(_MASK_INDICATORS, {"cutoff": mask_cutoff}) or 0)

        await audit.append(
            session,
            actor="system",
            action="RETENTION",
            target="database",
            payload={"deleted": deleted, "masked_indicators": masked, "policy": asdict(policy)},
            now=now,
        )
    log.info("retention done", extra={"extra_fields": {"deleted": deleted, "masked": masked}})
    return RetentionReport(ran=True, deleted=deleted, masked_indicators=masked)


async def retention_loop(
    sessions: async_sessionmaker[AsyncSession],
    policy: Callable[[], RetentionPolicy],
    now: Callable[[], datetime],
    interval_seconds: float = 86400,
) -> None:
    """Started once per engine instance; `policy` is read on every run (hot reload)."""
    while True:
        try:
            await run_retention(sessions, policy(), now())
        except Exception:
            log.exception("retention run failed; retried at the next interval")
        await asyncio.sleep(interval_seconds)
