"""Database engine and session factory (PROJECT_SPEC Sections 15, 17.1).

Every service connects with its own role through DATABASE_URL (engine_rw, panel_rw, action_rw).
"""

from __future__ import annotations

import os

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)


def make_engine(url: str | None = None) -> AsyncEngine:
    dsn = url or os.environ.get("DATABASE_URL", "")
    if not dsn:
        raise RuntimeError("DATABASE_URL is not set")
    return create_async_engine(dsn, pool_pre_ping=True)


def make_sessionmaker(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)
