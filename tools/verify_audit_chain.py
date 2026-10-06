"""Verifies the audit_log hash chain end to end (ADR-014, Section 15). `make audit-verify`.

Exit codes: 0 chain intact, 1 chain broken (tampering), 2 cannot run (configuration/database).
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from sqlalchemy.exc import SQLAlchemyError
from threatnet_engine.persistence.audit import verify_chain
from threatnet_engine.persistence.db import make_engine, make_sessionmaker
from threatnet_shared.logging import setup

log = setup("audit-verify")


async def _verify() -> int:
    engine = make_engine()
    try:
        async with make_sessionmaker(engine)() as session:
            result = await verify_chain(session)
    finally:
        await engine.dispose()
    fields = {
        "checked": result.checked,
        "first_bad_id": result.first_bad_id,
        "reason": result.reason,
        "last_hash": result.last_hash,
    }
    if result.ok:
        log.info("audit chain intact", extra={"extra_fields": fields})
        return 0
    log.error("audit chain broken", extra={"extra_fields": fields})
    return 1


def main(argv: list[str]) -> int:
    argparse.ArgumentParser(
        description="Verify the audit_log hash chain (ADR-014). Uses DATABASE_URL.",
        epilog="Exit codes: 0 intact, 1 broken, 2 could not run.",
    ).parse_args(argv)
    try:
        return asyncio.run(_verify())
    except (RuntimeError, SQLAlchemyError, OSError) as exc:
        log.error("audit verification could not run", extra={"extra_fields": {"error": str(exc)}})
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
