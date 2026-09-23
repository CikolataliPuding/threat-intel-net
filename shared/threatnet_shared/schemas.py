"""Veri sözleşmeleri (PROJECT_SPEC Bölüm 10).

KURAL: Şema değişikliği ADR gerektirir ve yalnızca eklemeli olabilir
(alan silme / yeniden adlandırma / anlam değiştirme yasak — Bölüm 18.2).
"""
from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from .enums import (
    SCHEMA_VERSION,
    ActionType,
    Completeness,
    IPClass,
    Outcome,
    SensorStatus,
)


class Base(BaseModel):
    model_config = ConfigDict(extra="allow")  # hoşgörülü okuyucu: yeni alanlar reddedilmez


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
    # NOT: şifreler ajanda maskelenir (Bölüm 20.2). details içinde 'password' alanı OLMAZ.


class NormalizedEvent(RawEvent):
    ip_class: IPClass
    received_at: datetime
    sensor_zone: str          # sensör KAYDINDAN gelir, olaydan değil
    sensor_status: SensorStatus
    is_whitelisted: bool = False
    source_confidence: float = 1.0


class ProviderResult(Base):
    provider: str
    status: str
    data: dict[str, Any] = Field(default_factory=dict)


class EnrichmentResult(Base):
    ip: str
    providers: dict[str, ProviderResult] = Field(default_factory=dict)
    internal: dict[str, Any] = Field(default_factory=dict)
    completeness: Completeness = Completeness.NONE


class ScoreBreakdown(Base):
    behavior: int
    reputation: int | None
    spread: int
    weights_used: dict[str, float]
    source_confidence: float
    repeat_offender_bonus: int = 0
    total: int


class Decision(Base):
    decision_id: UUID = Field(default_factory=uuid4)
    ip: str
    score: int
    breakdown: ScoreBreakdown
    outcome: Outcome
    ttl_seconds: int | None = None
    strategy: str
    policy_version: int
    triggering_event_id: UUID
    reason: str
    created_at: datetime


class BlockCommand(Base):
    command_id: UUID = Field(default_factory=uuid4)
    action: ActionType
    ip: str
    ttl_seconds: int | None = None
    decision_id: UUID | None = None
    actor: str = "system"          # "system" | "analyst:<ad>"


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
