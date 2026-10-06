"""Shared fixtures for tests against a real PostgreSQL (Sections 14, 15, 20.3).

These tests run only when TEST_DATABASE_URL points to an EMPTY, disposable database whose user
may create roles, e.g. `postgresql+asyncpg://threatnet:changeme@localhost:5432/threatnet_test`.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from threatnet_engine.persistence.db import make_engine, make_sessionmaker

DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "")
ALEMBIC_INI = (
    Path(__file__).resolve().parents[2]
    / "engine"
    / "threatnet_engine"
    / "persistence"
    / "alembic.ini"
)
# Tables emptied before each test that uses `sessions`; audit_log is append-only and kept.
_RESET = "TRUNCATE events, indicators, enrichments, decisions, actions, whitelist, alerts CASCADE"


@pytest.fixture(scope="session")
def migrated() -> None:
    if not DATABASE_URL:
        pytest.skip("TEST_DATABASE_URL not set")
    cfg = Config(str(ALEMBIC_INI))
    cfg.set_main_option("sqlalchemy.url", DATABASE_URL)
    command.upgrade(cfg, "head")


@pytest.fixture
async def sessions(migrated: None) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(DATABASE_URL)
    factory = make_sessionmaker(engine)
    async with factory() as session, session.begin():
        await session.execute(text(_RESET))
    yield factory
    await engine.dispose()
