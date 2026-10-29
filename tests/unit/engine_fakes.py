"""In-memory fakes for the engine core ports (Normalizer, Scorer, DecisionMaker); no Redis/DB."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from threatnet_engine.config.policy import load_policy
from threatnet_engine.normalize.normalizer import SensorRecord
from threatnet_engine.pipeline import IndicatorSnapshot, PipelineContext, WindowSnapshot
from threatnet_shared.enums import Completeness, IPClass, ProviderStatus, SensorStatus
from threatnet_shared.schemas import (
    EnrichmentResult,
    NormalizedEvent,
    PolicyConfig,
    ProviderResult,
    RawEvent,
)

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 10, 5, 3, 13, 0, tzinfo=UTC)


def fixed_clock() -> float:
    return NOW.timestamp()


def real_policy() -> PolicyConfig:
    """The repository's own policy.yaml, so the tests pin the shipped thresholds and weights."""
    return load_policy(ROOT / "policy" / "policy.yaml").config


class FakeRegistry:
    def __init__(self, sensors: dict[str, SensorRecord] | None = None) -> None:
        self.sensors = sensors or {
            "ssh-01": SensorRecord("honeypot_ssh", "dmz", SensorStatus.ACTIVE),
            "ssh-02": SensorRecord("honeypot_ssh", "dmz", SensorStatus.ACTIVE),
            "http-01": SensorRecord("honeypot_http", "dmz", SensorStatus.ACTIVE),
            "ssh-int-01": SensorRecord("honeypot_ssh", "internal", SensorStatus.ACTIVE),
        }

    async def lookup(self, sensor_id: str) -> SensorRecord | None:
        return self.sensors.get(sensor_id)


class FakeProcessed:
    def __init__(self) -> None:
        self.ids: set[UUID] = set()

    async def is_processed(self, event_id: UUID) -> bool:
        return event_id in self.ids


class FakeWhitelist:
    def __init__(self, ips: set[str] | None = None) -> None:
        self.ips = ips or set()

    async def contains(self, ip: str) -> bool:
        return ip in self.ips


class FakeWindows:
    """Members are event_id / sensor_id, like the Redis sorted sets (Section 13.1, step 7)."""

    def __init__(self) -> None:
        self.events: dict[str, dict[UUID, tuple[str, str]]] = {}

    async def add(
        self, ip: str, event_id: UUID, sensor_id: str, event_type: str, ts: datetime
    ) -> WindowSnapshot:
        self.events.setdefault(ip, {})[event_id] = (sensor_id, event_type)
        members = self.events[ip].values()
        return WindowSnapshot(
            event_counts=dict(Counter(t for _, t in members)),
            distinct_sensors=len({s for s, _ in members}),
        )


class FakeIndicators:
    def __init__(self, indicators: dict[str, IndicatorSnapshot] | None = None) -> None:
        self.indicators = indicators or {}

    async def snapshot(self, ip: str) -> IndicatorSnapshot | None:
        return self.indicators.get(ip)


def raw_event(**overrides: Any) -> RawEvent:
    data: dict[str, Any] = {
        "event_id": uuid4(),
        "sensor_id": "ssh-01",
        "sensor_type": "honeypot_ssh",
        "timestamp": "2026-10-05T03:12:44.512Z",
        "src_ip": "172.30.0.15",
        "src_port": 51234,
        "dst_port": 22,
        "event_type": "login_failed",
        "details": {"username": "root", "password_masked": "1****6", "password_length": 6},
    }
    return RawEvent.model_validate(data | overrides)


def abuse(confidence: int) -> EnrichmentResult:
    return EnrichmentResult(
        ip="8.8.8.8",
        providers={"abuseipdb": ProviderResult(status=ProviderStatus.OK, abuse_confidence=confidence)},  # type: ignore[call-arg]
        completeness=Completeness.PARTIAL,
    )


def context(
    *,
    events: dict[str, int],
    sensors: int = 1,
    enrichment: EnrichmentResult | None = None,
    indicator: IndicatorSnapshot | None = None,
    zone: str = "dmz",
    status: SensorStatus = SensorStatus.ACTIVE,
    confidence: float = 1.0,
    whitelisted: bool = False,
    policy: PolicyConfig | None = None,
) -> PipelineContext:
    """A context as the Normalizer would build it, for testing scoring and decisions directly."""
    event = NormalizedEvent.model_validate(
        raw_event(src_ip="8.8.8.8").model_dump()
        | {
            "ip_class": IPClass.PUBLIC,
            "received_at": NOW,
            "sensor_zone": zone,
            "sensor_status": status,
            "is_whitelisted": whitelisted,
            "source_confidence": confidence,
        }
    )
    return PipelineContext(
        event=event,
        window=WindowSnapshot(event_counts=events, distinct_sensors=sensors),
        policy=policy or real_policy(),
        indicator=indicator,
        enrichment=enrichment,
    )
