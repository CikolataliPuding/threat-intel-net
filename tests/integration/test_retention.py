"""Retention job against a real PostgreSQL (Section 20.3, decision #11).

Runs only when TEST_DATABASE_URL points to an EMPTY, disposable database whose user may create
roles (see test_audit_chain.py).
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from threatnet_engine.persistence import audit
from threatnet_engine.persistence.db import make_engine, make_sessionmaker
from threatnet_engine.persistence.retention import RetentionPolicy, run_retention

URL = os.environ.get("TEST_DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_DATABASE_URL not set")
ALEMBIC_INI = (
    Path(__file__).resolve().parents[2]
    / "engine"
    / "threatnet_engine"
    / "persistence"
    / "alembic.ini"
)
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def migrated() -> None:
    cfg = Config(str(ALEMBIC_INI))
    cfg.set_main_option("sqlalchemy.url", URL)
    command.upgrade(cfg, "head")


@pytest.fixture
async def sessions(migrated: None) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine: AsyncEngine = make_engine(URL)
    factory = make_sessionmaker(engine)
    async with factory() as s, s.begin():
        await s.execute(
            text(
                "TRUNCATE events, indicators, enrichments, decisions, actions, whitelist, alerts CASCADE"
            )
        )
    yield factory
    await engine.dispose()


async def _indicator(
    s: AsyncSession, ip: str, state: str, last_seen: datetime, blocks: int = 0
) -> None:
    await s.execute(
        text(
            "INSERT INTO indicators (ip, state, current_score, first_seen, last_seen, block_count) "
            "VALUES (CAST(:ip AS inet), :state, 40, :seen, :seen, :blocks)"
        ),
        {"ip": ip, "state": state, "seen": last_seen, "blocks": blocks},
    )


async def test_retention_deletes_and_masks(sessions: async_sessionmaker[AsyncSession]) -> None:
    old, recent = NOW - timedelta(days=100), NOW - timedelta(days=1)
    async with sessions() as s, s.begin():
        await s.execute(
            text(
                "INSERT INTO events (event_id, schema_version, sensor_id, sensor_type, sensor_zone, "
                "sensor_status, src_ip, ip_class, event_type, details, is_whitelisted, "
                "source_confidence, ts, received_at) VALUES "
                "(:a, '1.0', 'ssh-01', 'honeypot_ssh', 'dmz', 'ACTIVE', '8.8.8.8', 'public', "
                "'connection', '{}', false, 1.0, :old, :old), "
                "(:b, '1.0', 'ssh-01', 'honeypot_ssh', 'dmz', 'ACTIVE', '8.8.8.8', 'public', "
                "'connection', '{}', false, 1.0, :recent, :recent)"
            ),
            {"a": uuid4(), "b": uuid4(), "old": old, "recent": recent},
        )
        await _indicator(s, "8.8.4.4", "MONITORING", old, blocks=1)
        await _indicator(s, "8.8.4.5", "EXPIRED", old - timedelta(days=1), blocks=2)
        await _indicator(s, "8.8.8.8", "MONITORING", recent)
        await _indicator(s, "9.9.9.9", "BLOCKED", old)
        await _indicator(s, "2001:db8::1", "MONITORING", old)

    report = await run_retention(sessions, RetentionPolicy(), NOW)
    assert report.ran
    assert report.deleted["events"] == 1
    assert report.masked_indicators == 3

    async with sessions() as s:
        rows = {
            r.ip: r
            for r in await s.execute(
                text("SELECT host(ip) AS ip, state, block_count FROM indicators")
            )
        }
    assert set(rows) == {"8.8.4.0", "8.8.8.8", "9.9.9.9", "2001:db8::"}
    assert rows["8.8.4.0"].block_count == 3  # two addresses merged
    assert rows["8.8.4.0"].state == "MONITORING"  # state of the most recently seen one

    again = await run_retention(sessions, RetentionPolicy(), NOW)
    assert again.masked_indicators == 0, "masked rows are not masked again"
    async with sessions() as s:
        assert (await audit.verify_chain(s)).ok


async def test_retention_runs_on_one_instance_only(
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    async with sessions() as holder, holder.begin():
        await holder.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": 0x726574656E74696F})
        report = await run_retention(sessions, RetentionPolicy(), NOW)
    assert not report.ran
