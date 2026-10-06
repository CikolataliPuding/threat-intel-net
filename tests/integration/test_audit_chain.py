"""Schema, roles and audit chain against a real PostgreSQL (Section 15, ADR-014, T-07).

Runs only when TEST_DATABASE_URL points to an EMPTY, disposable database whose user may create
roles, e.g. `postgresql+asyncpg://threatnet:changeme@localhost:5432/threatnet_test`.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine
from threatnet_engine.persistence import audit
from threatnet_engine.persistence.db import make_engine, make_sessionmaker
from threatnet_engine.persistence.models import Base

URL = os.environ.get("TEST_DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_DATABASE_URL not set")
ALEMBIC_INI = (
    Path(__file__).resolve().parents[2]
    / "engine"
    / "threatnet_engine"
    / "persistence"
    / "alembic.ini"
)


@pytest.fixture(scope="module")
def migrated() -> None:
    cfg = Config(str(ALEMBIC_INI))
    cfg.set_main_option("sqlalchemy.url", URL)
    command.upgrade(cfg, "head")


@pytest.fixture
async def engine(migrated: None) -> AsyncIterator[AsyncEngine]:
    eng = make_engine(URL)
    yield eng
    await eng.dispose()


async def test_models_match_migrations(engine: AsyncEngine) -> None:
    def diff(conn: Connection) -> list[object]:
        return list(compare_metadata(MigrationContext.configure(conn), Base.metadata))

    async with engine.connect() as conn:
        assert await conn.run_sync(diff) == []


async def test_audit_append_and_verify(engine: AsyncEngine) -> None:
    sessions = make_sessionmaker(engine)
    async with sessions() as session, session.begin():
        await audit.append(session, actor="system", action="BLOCK", target="203.0.113.7")
        await audit.append(
            session, actor="analyst:ayse", action="UNBLOCK", target="203.0.113.7", payload={"x": 1}
        )
    async with sessions() as session:
        result = await audit.verify_chain(session)
    assert result.ok
    assert result.checked >= 2


@pytest.mark.parametrize("role", ["engine_rw", "panel_rw", "action_rw"])
@pytest.mark.parametrize(
    "sql", ["UPDATE audit_log SET actor = 'x'", "DELETE FROM audit_log", "TRUNCATE audit_log"]
)
async def test_app_roles_cannot_modify_audit_log(engine: AsyncEngine, role: str, sql: str) -> None:
    async with make_sessionmaker(engine)() as session:
        with pytest.raises(DBAPIError, match="permission denied"):
            async with session.begin():
                await session.execute(text(f"SET LOCAL ROLE {role}"))
                await session.execute(text(sql))


async def test_app_roles_can_append(engine: AsyncEngine) -> None:
    async with make_sessionmaker(engine)() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE action_rw"))
        await audit.append(session, actor="system", action="BLOCK", target="203.0.113.8")


async def test_trigger_blocks_owner_updates(engine: AsyncEngine) -> None:
    sessions = make_sessionmaker(engine)
    async with sessions() as session, session.begin():
        await audit.append(session, actor="system", action="TEST", target="t")
    async with sessions() as session:
        with pytest.raises(DBAPIError, match="append-only"):
            async with session.begin():
                await session.execute(text("UPDATE audit_log SET actor = 'x'"))


async def _set_last_target(engine: AsyncEngine, target: str) -> None:
    """Edits the newest row as the table owner would, bypassing the append-only trigger."""
    async with make_sessionmaker(engine)() as session, session.begin():
        await session.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        await session.execute(
            text("UPDATE audit_log SET target = :t WHERE id = (SELECT max(id) FROM audit_log)"),
            {"t": target},
        )
        await session.execute(text("ALTER TABLE audit_log ENABLE TRIGGER USER"))


async def test_tampering_detected(engine: AsyncEngine) -> None:
    sessions = make_sessionmaker(engine)
    original = "198.51.100.9"
    async with sessions() as session, session.begin():
        await audit.append(session, actor="system", action="BLOCK", target=original)
    await _set_last_target(engine, "10.0.0.1")
    try:
        async with sessions() as session:
            result = await audit.verify_chain(session)
        assert not result.ok
        assert result.reason == "row content does not match its hash"
    finally:
        # Restore the row: later tests verify the whole chain in the same database.
        await _set_last_target(engine, original)
    async with sessions() as session:
        assert (await audit.verify_chain(session)).ok
