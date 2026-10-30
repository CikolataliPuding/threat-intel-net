"""SQLAlchemy models (PROJECT_SPEC Section 15).

These are storage models, not message contracts: the contracts live in
`threatnet_shared.schemas` (Rule 2). Migrations are additive only (Section 18.2); a change here
needs a new Alembic revision under `migrations/versions/`.

`audit_log` is append-only (ADR-014): rows are written through `persistence.audit.append`, never
updated or deleted.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, ClassVar
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import CIDR, INET, JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# Stable constraint names so that later migrations can refer to them.
NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

INDICATOR_STATES = (
    "DETECTED",
    "ENRICHED",
    "SCORED",
    "PENDING_APPROVAL",
    "BLOCKED",
    "BLOCK_FAILED",
    "ALERTED",
    "MONITORING",
    "EXPIRED",
)
OUTCOMES = ("AUTO_BLOCK", "PENDING_APPROVAL", "ALERT", "MONITOR")
APPROVAL_STATUSES = ("pending", "approved", "rejected", "expired")
ACTION_TYPES = ("BLOCK", "UNBLOCK")
ACTION_STATUSES = ("executed", "failed", "skipped_whitelisted")
SENSOR_STATUSES = ("QUARANTINED", "ACTIVE", "OFFLINE", "DISABLED", "REJECTED")
COMPLETENESS = ("full", "partial", "none")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    type_annotation_map: ClassVar[dict[Any, Any]] = {
        datetime: DateTime(timezone=True),
        dict[str, Any]: JSONB,
        UUID: PG_UUID(as_uuid=True),
    }


class Event(Base):
    __tablename__ = "events"

    event_id: Mapped[UUID] = mapped_column(primary_key=True)
    schema_version: Mapped[str] = mapped_column(String(16))
    sensor_id: Mapped[str] = mapped_column(String(64))
    sensor_type: Mapped[str] = mapped_column(String(32))
    sensor_zone: Mapped[str] = mapped_column(String(16))
    sensor_status: Mapped[str] = mapped_column(String(16))
    src_ip: Mapped[str] = mapped_column(INET)
    src_port: Mapped[int | None]
    dst_port: Mapped[int | None]
    ip_class: Mapped[str] = mapped_column(String(16))
    event_type: Mapped[str] = mapped_column(String(64))
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)
    is_whitelisted: Mapped[bool] = mapped_column(default=False)
    source_confidence: Mapped[float]
    ts: Mapped[datetime]
    received_at: Mapped[datetime]

    __table_args__ = (
        Index(None, "src_ip", "ts"),
        Index(None, "received_at"),
    )


class Indicator(Base):
    __tablename__ = "indicators"

    ip: Mapped[str] = mapped_column(INET, primary_key=True)
    state: Mapped[str] = mapped_column(String(20))
    current_score: Mapped[int] = mapped_column(default=0)
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    block_count: Mapped[int] = mapped_column(default=0)

    __table_args__ = (
        CheckConstraint(_in("state", INDICATOR_STATES), name="state"),
        CheckConstraint("current_score BETWEEN 0 AND 100", name="current_score"),
        Index(None, "state"),
        Index(None, "last_seen"),
    )


class Enrichment(Base):
    __tablename__ = "enrichments"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    ip: Mapped[str] = mapped_column(INET)
    event_id: Mapped[UUID | None]  # event that triggered the enrichment (traceability, NFR-08)
    providers: Mapped[dict[str, Any]]
    internal: Mapped[dict[str, Any]] = mapped_column(default=dict)
    completeness: Mapped[str] = mapped_column(String(8))
    created_at: Mapped[datetime]

    __table_args__ = (
        CheckConstraint(_in("completeness", COMPLETENESS), name="completeness"),
        Index(None, "ip", "created_at"),
        Index(None, "created_at"),
    )


class DecisionRow(Base):
    __tablename__ = "decisions"

    decision_id: Mapped[UUID] = mapped_column(primary_key=True)
    ip: Mapped[str] = mapped_column(INET)
    score: Mapped[int]
    breakdown: Mapped[dict[str, Any]]
    outcome: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(Text)
    strategy: Mapped[str] = mapped_column(String(32))
    policy_version: Mapped[int]
    # No foreign keys to events/enrichments: events are deleted after 30 days, decisions are kept
    # for a year (Section 20.3).
    triggering_event_id: Mapped[UUID]
    enrichment_id: Mapped[int | None] = mapped_column(BigInteger)
    ttl_seconds: Mapped[int | None]
    created_at: Mapped[datetime]  # = decided_at, set by the decision step (Section 22.3)

    __table_args__ = (
        CheckConstraint(_in("outcome", OUTCOMES), name="outcome"),
        CheckConstraint("score BETWEEN 0 AND 100", name="score"),
        Index(None, "ip", "created_at"),
        Index(None, "created_at"),
    )


class Approval(Base):
    __tablename__ = "approvals"

    decision_id: Mapped[UUID] = mapped_column(
        ForeignKey("decisions.decision_id", ondelete="CASCADE"), primary_key=True
    )
    status: Mapped[str] = mapped_column(String(16), default="pending")
    analyst: Mapped[str | None] = mapped_column(String(64))
    reason: Mapped[str | None] = mapped_column(Text)  # mandatory on rejection (UC-03 3a)
    created_at: Mapped[datetime]
    resolved_at: Mapped[datetime | None]

    __table_args__ = (
        CheckConstraint(_in("status", APPROVAL_STATUSES), name="status"),
        CheckConstraint("status <> 'rejected' OR reason IS NOT NULL", name="reject_reason"),
        Index(None, "status", "created_at"),
    )


class ActionRow(Base):
    __tablename__ = "actions"

    command_id: Mapped[UUID] = mapped_column(primary_key=True)  # idempotency (Section 11)
    decision_id: Mapped[UUID | None]  # None for manual blocks/unblocks
    ip: Mapped[str] = mapped_column(INET)
    action: Mapped[str] = mapped_column(String(8))
    actor: Mapped[str] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(24))
    ttl_seconds: Mapped[int | None]
    attempts: Mapped[int] = mapped_column(default=0)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime]
    executed_at: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]

    __table_args__ = (
        CheckConstraint(_in("action", ACTION_TYPES), name="action"),
        CheckConstraint(_in("status", ACTION_STATUSES), name="status"),
        CheckConstraint("actor = 'system' OR actor LIKE 'analyst:_%'", name="actor"),
        Index(None, "ip", "created_at"),
        Index(None, "status", "expires_at"),
    )


class WhitelistEntry(Base):
    """Dynamic whitelist managed from the panel. The static part lives in policy.yaml."""

    __tablename__ = "whitelist"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    cidr: Mapped[str] = mapped_column(CIDR, unique=True)
    note: Mapped[str | None] = mapped_column(Text)
    added_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class AuditLog(Base):
    """Append-only, hash-chained (ADR-014). Write only through `persistence.audit.append`."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    ts: Mapped[datetime]
    actor: Mapped[str] = mapped_column(String(80))
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(255))
    payload: Mapped[dict[str, Any]] = mapped_column(default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)

    __table_args__ = (
        CheckConstraint("hash ~ '^[0-9a-f]{64}$'", name="hash_hex"),
        CheckConstraint("prev_hash ~ '^[0-9a-f]{64}$'", name="prev_hash_hex"),
    )


class Sensor(Base):
    __tablename__ = "sensors"

    sensor_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sensor_type: Mapped[str] = mapped_column(String(32))
    zone: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16))
    agent_version: Mapped[str] = mapped_column(String(32))
    first_seen: Mapped[datetime]
    last_heartbeat_at: Mapped[datetime | None]
    approved_by: Mapped[str | None] = mapped_column(String(80))
    approved_at: Mapped[datetime | None]

    __table_args__ = (CheckConstraint(_in("status", SENSOR_STATUSES), name="status"),)


class ConfigVersion(Base):
    __tablename__ = "config_versions"

    version: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    content: Mapped[dict[str, Any]]
    loaded_at: Mapped[datetime]
    loaded_by: Mapped[str] = mapped_column(String(80))


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    ts: Mapped[datetime]
    severity: Mapped[str] = mapped_column(String(16))
    type: Mapped[str] = mapped_column(String(64))
    target: Mapped[str | None] = mapped_column(String(255))
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)
    acknowledged_by: Mapped[str | None] = mapped_column(String(80))
    acknowledged_at: Mapped[datetime | None]

    __table_args__ = (
        CheckConstraint("severity IN ('low', 'medium', 'high', 'critical')", name="severity"),
        Index(None, "ts"),
    )
