"""Data contracts (PROJECT_SPEC Section 10).

RULE: A schema change requires an ADR and must be additive only
(no removing / renaming / changing the meaning of fields — Section 18.2).
"""

from __future__ import annotations

from datetime import datetime
from ipaddress import IPv4Network, IPv6Network
from typing import Annotated, Any, Literal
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

# Honeypot sensor types are the primary signal; every other source is secondary (ADR-017).
PRIMARY_SOURCE_PREFIX = "honeypot_"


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


class Alert(Base):
    """Message on the `alerts` exchange (Section 22.5); stored in `alerts` (Section 15)."""

    alert_id: UUID = Field(default_factory=uuid4)
    ts: datetime
    severity: Literal["low", "medium", "high"]
    type: str  # e.g. "event_rejected", "invalid_policy", "internal_zone"
    target: str  # sensor id, IP or file the alert is about
    details: dict[str, Any] = Field(default_factory=dict)


# --- Policy configuration (policy/policy.yaml, Section 17.2; validated on every load, Section 17.3) ---
# Strict on purpose: a typo in a threshold or weight must be rejected, not silently ignored
# (ADR-011: a new key needs a code change first, then the file change). `enrichment` stays open
# for keys owned by the enrichment code (e.g. `rate_limits`, ADR-006).

_WEIGHT_TOLERANCE = 1e-6


class _StrictConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")


class WindowsConfig(_StrictConfig):
    behavior_seconds: int = Field(ge=1)
    spread_seconds: int = Field(ge=1)


class ScoringWeights(_StrictConfig):
    behavior: float = Field(ge=0.0, le=1.0)
    reputation: float = Field(ge=0.0, le=1.0)
    spread: float = Field(ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _sum_to_one(self) -> ScoringWeights:
        if abs(self.behavior + self.reputation + self.spread - 1.0) > _WEIGHT_TOLERANCE:
            raise ValueError("scoring weights must add up to 1.0")
        return self


class RepeatedEventScore(_StrictConfig):
    """`login_failed: { base: 20, per_event: 2, max: 50 }` (Section 13.3)."""

    base: Score
    per_event: int = Field(ge=0)
    max: Score


class ScoringConfig(_StrictConfig):
    strategy: str
    weights: ScoringWeights
    repeat_offender_bonus: int = Field(ge=0)
    event_scores: dict[str, Score | RepeatedEventScore]
    unknown_event_score: Score
    spread_scores: dict[str, Score]
    source_confidence: dict[str, float]

    @model_validator(mode="after")
    def _check_tables(self) -> ScoringConfig:
        for key in self.spread_scores:
            if not key.rstrip("+").isdigit() or ("+" in key and not key.endswith("+")):
                raise ValueError(f"spread_scores key {key!r} must be a count like '2' or '3+'")
        if "default" not in self.source_confidence:
            raise ValueError("source_confidence needs a 'default' entry")
        if any(not 0.0 <= v <= 1.0 for v in self.source_confidence.values()):
            raise ValueError("source_confidence values must be between 0 and 1")
        return self


class DecisionConfig(_StrictConfig):
    auto_block_threshold: Score
    approval_threshold: Score
    approval_timeout_minutes: int = Field(ge=1)
    zone_rules: dict[str, Literal["score_based", "alert"]]

    @model_validator(mode="after")
    def _ordered_thresholds(self) -> DecisionConfig:
        if self.approval_threshold >= self.auto_block_threshold:
            raise ValueError("approval_threshold must be below auto_block_threshold")
        return self


class TtlConfig(_StrictConfig):
    initial_seconds: int = Field(ge=1)
    multiplier: float = Field(ge=1.0)
    max_seconds: int = Field(ge=1)

    @model_validator(mode="after")
    def _max_not_below_initial(self) -> TtlConfig:
        if self.max_seconds < self.initial_seconds:
            raise ValueError("ttl.max_seconds must not be below ttl.initial_seconds")
        return self


class EnrichmentConfig(BaseModel):
    model_config = ConfigDict(extra="allow")

    skip_external_for_event_types_only: list[str]
    virustotal_when_abuseipdb_between: tuple[Score, Score]
    cache_ttl_seconds: dict[str, int]
    timeout_seconds: float = Field(gt=0)
    circuit_breaker: dict[str, int]


class NormalizationConfig(_StrictConfig):
    max_clock_skew_seconds: int = Field(ge=0)


class PolicyConfig(_StrictConfig):
    version: int = Field(ge=1)
    windows: WindowsConfig
    scoring: ScoringConfig
    decision: DecisionConfig
    ttl: TtlConfig
    enrichment: EnrichmentConfig
    normalization: NormalizationConfig
    whitelist_static: list[IPv4Network | IPv6Network]

    @model_validator(mode="after")
    def _secondary_sources_never_auto_block(self) -> PolicyConfig:
        """NFR-03 / ADR-017: an IP seen only by a secondary source (`auth_log`, or a sensor type
        that falls back to `default`) must never reach `auto_block_threshold`. The highest score
        such a source can produce is every component at 100 plus the repeat-offender bonus, times
        its factor, rounded half up (Section 13.3). A hot reload that breaks this is rejected."""
        bonus = self.scoring.repeat_offender_bonus
        threshold = self.decision.auto_block_threshold
        for source, factor in self.scoring.source_confidence.items():
            if source.startswith(PRIMARY_SOURCE_PREFIX):
                continue
            # round_half_up(x) >= threshold  <=>  x >= threshold - 0.5
            if (100 + bonus) * factor >= threshold - 0.5:
                raise ValueError(
                    f"source_confidence.{source}={factor} lets a secondary source alone reach "
                    f"auto_block_threshold {threshold} (NFR-03, ADR-017)"
                )
        return self
