"""Data contracts (PROJECT_SPEC Section 10).

RULE: A schema change requires an ADR and must be additive only
(no removing / renaming / changing the meaning of fields — Section 18.2).
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .enums import (
    SCHEMA_VERSION,
    ActionType,
    Completeness,
    IPClass,
    Outcome,
    ProviderStatus,
    SensorStatus,
)

# Every score and score component is 0-100 (Section 13.3).
Score = Annotated[int, Field(ge=0, le=100)]


class Base(BaseModel):
    model_config = ConfigDict(extra="allow")  # tolerant reader: unknown fields are not rejected


class RawEvent(Base):
    schema_version: str = SCHEMA_VERSION
    event_id: UUID = Field(default_factory=uuid4)
    sensor_id: str
    sensor_type: str
    timestamp: datetime
    src_ip: str
    src_port: int | None = None
    dst_port: int | None = None
    event_type: str
    details: dict[str, Any] = Field(default_factory=dict)
    # NOTE: passwords are masked in the agent (Section 20.2). details NEVER contains 'password'.


class NormalizedEvent(RawEvent):
    ip_class: IPClass
    received_at: datetime
    sensor_zone: str  # comes from the sensor REGISTRY, never from the event
    sensor_status: SensorStatus
    is_whitelisted: bool = False
    source_confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class ProviderResult(Base):
    """One provider's answer (Section 10.3); the provider name is the key in `providers`.

    Provider-specific fields (`abuse_confidence`, `total_reports`, `country`, `usage_type`,
    `asn`, `last_analysis_stats`, ...) are flat extra fields, not nested.
    """

    status: ProviderStatus
    cached: bool = False
    reason: str | None = None  # why it was skipped / failed, e.g. "tiered_policy"


class InternalHistory(Base):
    """Internal sources (PostgreSQL + Redis windows), Section 10.3 `internal`."""

    first_seen: datetime | None = None
    events_10m: int = Field(default=0, ge=0)
    distinct_sensors_10m: int = Field(default=0, ge=0)
    previous_blocks: int = Field(default=0, ge=0)


class EnrichmentResult(Base):
    ip: str
    providers: dict[str, ProviderResult] = Field(default_factory=dict)
    internal: InternalHistory = Field(default_factory=InternalHistory)
    completeness: Completeness = Completeness.NONE


class ScoreBreakdown(Base):
    behavior: Score
    reputation: Score | None  # None when completeness == "none"
    spread: Score
    weights_used: dict[str, float]
    source_confidence: float = Field(ge=0.0, le=1.0)
    # repeat_offender_bonus and total: ADR-018 (accepted); total always equals Decision.score
    repeat_offender_bonus: int = Field(default=0, ge=0)
    total: Score


class Decision(Base):
    decision_id: UUID = Field(default_factory=uuid4)
    ip: str
    score: Score
    breakdown: ScoreBreakdown
    outcome: Outcome
    ttl_seconds: int | None = Field(default=None, ge=1)
    strategy: str
    policy_version: int = Field(ge=1)
    triggering_event_id: UUID
    reason: str
    created_at: datetime  # = decided_at for latency measurement (Section 22.3)

    @model_validator(mode="after")
    def _score_matches_breakdown(self) -> Decision:
        # ADR-018: the stored breakdown must explain the stored score.
        if self.breakdown.total != self.score:
            raise ValueError(
                f"breakdown.total ({self.breakdown.total}) must equal score ({self.score})"
            )
        return self


class BlockCommand(Base):
    # Same rule as _block_is_time_limited, so the generated JSON Schema carries it too.
    model_config = ConfigDict(
        json_schema_extra={
            "if": {"properties": {"action": {"const": "BLOCK"}}},
            "then": {
                "required": ["ttl_seconds"],
                "properties": {"ttl_seconds": {"type": "integer"}},
            },
        }
    )

    command_id: UUID = Field(default_factory=uuid4)
    action: ActionType
    ip: str
    ttl_seconds: int | None = Field(default=None, ge=1)
    decision_id: UUID | None = None
    actor: str = Field(default="system", pattern=r"^(system|analyst:[^\s:]+)$")

    @model_validator(mode="after")
    def _block_is_time_limited(self) -> BlockCommand:
        # FR-11 / ADR-005: a block without a TTL would be permanent (`ipset ... timeout 0`).
        if self.action == ActionType.BLOCK and self.ttl_seconds is None:
            raise ValueError("BLOCK requires ttl_seconds")
        return self


class Heartbeat(Base):
    schema_version: str = SCHEMA_VERSION
    sensor_id: str
    sensor_type: str
    declared_zone: str
    agent_version: str
    supported_schema_versions: list[str] = [SCHEMA_VERSION]
    buffer_bytes: int = 0
    events_since_last: int = 0
    timestamp: datetime
