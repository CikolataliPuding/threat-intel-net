"""Action-agent store against a real PostgreSQL (Sections 14, 15).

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
from threatnet_action.store import ActionRecord, AlertSpec, SqlActionStore
from threatnet_engine.persistence import audit
from threatnet_engine.persistence.db import make_engine, make_sessionmaker
from threatnet_shared.enums import ActionType, IndicatorState
from threatnet_shared.schemas import BlockCommand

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


def _cmd(ip: str, ttl: int = 3600) -> BlockCommand:
    return BlockCommand(action=ActionType.BLOCK, ip=ip, ttl_seconds=ttl, decision_id=uuid4())


async def test_action_store_roundtrip(sessions: async_sessionmaker[AsyncSession]) -> None:
    store = SqlActionStore(sessions)
    cmd = _cmd("8.8.8.8", ttl=60)
    rec = ActionRecord(
        cmd,
        "executed",
        attempts=1,
        created_at=NOW,
        executed_at=NOW,
        expires_at=NOW + timedelta(seconds=60),
        indicator_state=IndicatorState.BLOCKED,
    )
    assert await store.record(rec)
    assert await store.seen(cmd.command_id)
    assert not await store.record(rec), "second delivery is not recorded twice"
    assert [b.ip for b in await store.active_blocks(NOW)] == ["8.8.8.8"]

    assert await store.expire_due(NOW) == []
    assert await store.expire_due(NOW + timedelta(seconds=61)) == ["8.8.8.8"]
    async with sessions() as s:
        row = (
            await s.execute(text("SELECT state, block_count FROM indicators WHERE ip = '8.8.8.8'"))
        ).one()
    assert (row.state, row.block_count) == ("EXPIRED", 1)


async def test_action_store_failure_writes_alert(
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    store = SqlActionStore(sessions)
    cmd = _cmd("9.9.9.9")
    await store.record(
        ActionRecord(
            cmd,
            "failed",
            attempts=4,
            created_at=NOW,
            error="/block: http_500",
            indicator_state=IndicatorState.BLOCK_FAILED,
            alert=AlertSpec("high", "BLOCK_FAILED", "9.9.9.9", {"command_id": cmd.command_id}),
        )
    )
    async with sessions() as s:
        alert = (await s.execute(text("SELECT severity, type FROM alerts"))).one()
        assert (alert.severity, alert.type) == ("high", "BLOCK_FAILED")
        assert (await audit.verify_chain(s)).ok


async def test_dynamic_whitelist_lookup(sessions: async_sessionmaker[AsyncSession]) -> None:
    async with sessions() as s, s.begin():
        await s.execute(
            text("INSERT INTO whitelist (cidr, added_by) VALUES ('8.8.4.0/24', 'admin:test')")
        )
    store = SqlActionStore(sessions)
    assert await store.is_whitelisted("8.8.4.4")
    assert not await store.is_whitelisted("8.8.8.8")


async def test_unblock_hides_block_from_reconciliation(
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    store = SqlActionStore(sessions)
    blk = _cmd("8.8.8.8")
    await store.record(
        ActionRecord(blk, "executed", 1, NOW, executed_at=NOW, expires_at=NOW + timedelta(hours=1))
    )
    unb = BlockCommand(action=ActionType.UNBLOCK, ip="8.8.8.8", actor="analyst:ayse")
    later = NOW + timedelta(minutes=5)
    await store.record(ActionRecord(unb, "executed", 1, later, executed_at=later))
    assert await store.active_blocks(later) == []
