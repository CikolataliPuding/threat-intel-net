"""Append-only, hash-chained audit log (ADR-014, PROJECT_SPEC Section 15).

hash = SHA-256(prev_hash || canonical_json({ts, actor, action, target, payload}))

The canonical form is part of ADR-014: changing it breaks verification of every existing row.
Writers serialise on a transaction-scoped advisory lock so the chain stays linear with several
writers (two engine instances, the action agent, the panel). Rows are never updated or deleted
(Rule 8); the database enforces that with grants and a trigger (migration 0001).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from pydantic_core import to_jsonable_python
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .models import AuditLog

GENESIS_HASH = "0" * 64
# Key of the transaction-scoped advisory lock shared by every audit writer ("threatne" in ASCII).
AUDIT_LOCK_KEY = 0x7468726561746E65
VERIFY_PAGE_SIZE = 1000


@dataclass(frozen=True)
class AuditRecord:
    id: int
    ts: datetime
    actor: str
    action: str
    target: str
    payload: dict[str, Any]
    prev_hash: str
    hash: str


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    checked: int
    first_bad_id: int | None = None
    reason: str | None = None
    last_hash: str = GENESIS_HASH


def _ts(ts: datetime) -> str:
    if ts.tzinfo is None:
        raise ValueError("audit timestamps must be timezone-aware")
    return ts.astimezone(UTC).isoformat(timespec="microseconds")


def canonical(ts: datetime, actor: str, action: str, target: str, payload: Any) -> bytes:
    body = {"ts": _ts(ts), "actor": actor, "action": action, "target": target, "payload": payload}
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()


def compute_hash(
    prev_hash: str, ts: datetime, actor: str, action: str, target: str, payload: Any
) -> str:
    return hashlib.sha256(
        prev_hash.encode("ascii") + canonical(ts, actor, action, target, payload)
    ).hexdigest()


def _not_serializable(value: Any) -> Any:
    raise TypeError(f"audit payload value of type {type(value).__name__} is not JSON-serializable")


def normalize_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """UUIDs, datetimes, enums... -> JSON-native values, exactly as JSONB will return them.

    Anything else is refused instead of being stored in a form the verifier cannot reproduce.
    """
    result: dict[str, Any] = to_jsonable_python(payload, fallback=_not_serializable)
    return result


class ChainVerifier:
    """Walks the chain in id order and stops at the first broken row.

    A changed row fails its own hash; a deleted, inserted or reordered row breaks the
    prev_hash link of the row after it. Gaps in `id` alone are not an error: an identity value
    is consumed by a rolled-back transaction too.
    """

    def __init__(self, start_hash: str = GENESIS_HASH) -> None:
        self._prev_hash = start_hash
        self._last_id: int | None = None
        self._checked = 0
        self._failure: VerifyResult | None = None

    def feed(self, rec: AuditRecord) -> bool:
        """False once the chain is broken; further rows are ignored."""
        if self._failure is not None:
            return False
        self._checked += 1
        reason: str | None = None
        if self._last_id is not None and rec.id <= self._last_id:
            reason = "rows out of order"
        elif rec.prev_hash != self._prev_hash:
            reason = "prev_hash does not match the previous row"
        elif rec.hash != compute_hash(
            rec.prev_hash, rec.ts, rec.actor, rec.action, rec.target, rec.payload
        ):
            reason = "row content does not match its hash"
        if reason is not None:
            self._failure = VerifyResult(False, self._checked, rec.id, reason, self._prev_hash)
            return False
        self._prev_hash = rec.hash
        self._last_id = rec.id
        return True

    def result(self) -> VerifyResult:
        return self._failure or VerifyResult(True, self._checked, last_hash=self._prev_hash)


def verify_records(records: Iterable[AuditRecord], start_hash: str = GENESIS_HASH) -> VerifyResult:
    verifier = ChainVerifier(start_hash)
    for rec in records:
        if not verifier.feed(rec):
            break
    return verifier.result()


def _record(row: AuditLog) -> AuditRecord:
    return AuditRecord(
        id=row.id,
        ts=row.ts,
        actor=row.actor,
        action=row.action,
        target=row.target,
        payload=row.payload,
        prev_hash=row.prev_hash,
        hash=row.hash,
    )


async def append(
    session: AsyncSession,
    *,
    actor: str,
    action: str,
    target: str,
    payload: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> AuditRecord:
    """Adds one row in the caller's transaction (write it together with the business change)."""
    await session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": AUDIT_LOCK_KEY})
    last = await session.scalar(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1))
    prev_hash = last or GENESIS_HASH
    ts = now or datetime.now(UTC)
    body = normalize_payload(payload or {})
    row = AuditLog(
        ts=ts,
        actor=actor,
        action=action,
        target=target,
        payload=body,
        prev_hash=prev_hash,
        hash=compute_hash(prev_hash, ts, actor, action, target, body),
    )
    session.add(row)
    await session.flush()
    return _record(row)


async def iter_records(session: AsyncSession) -> AsyncIterator[AuditRecord]:
    last_id = 0
    while True:
        rows = (
            await session.scalars(
                select(AuditLog)
                .where(AuditLog.id > last_id)
                .order_by(AuditLog.id)
                .limit(VERIFY_PAGE_SIZE)
            )
        ).all()
        if not rows:
            return
        for row in rows:
            yield _record(row)
        last_id = rows[-1].id
        session.expunge_all()


async def verify_chain(session: AsyncSession) -> VerifyResult:
    verifier = ChainVerifier()
    async for rec in iter_records(session):
        if not verifier.feed(rec):
            break
    return verifier.result()
