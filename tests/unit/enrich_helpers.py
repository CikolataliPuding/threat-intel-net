"""Shared builders for the enrichment tests (not a test module)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, ClassVar

from threatnet_engine.enrich.adapters.base import (
    ExternalThreatIntelAdapter,
    ProviderError,
    ThreatIntelAdapter,
    Tier,
)
from threatnet_engine.pipeline import PipelineContext
from threatnet_shared.enums import IPClass, ProviderStatus, SensorStatus
from threatnet_shared.schemas import NormalizedEvent, ProviderResult

ENRICHMENT_POLICY: dict[str, Any] = {
    "skip_external_for_event_types_only": ["connection", "http_probe"],
    "virustotal_when_abuseipdb_between": [20, 79],
    "cache_ttl_seconds": {"abuseipdb": 21600, "virustotal": 43200, "negative": 3600},
    "timeout_seconds": 3,
    "circuit_breaker": {"failure_threshold": 5, "open_seconds": 60},
    "rate_limits": {"abuseipdb": {"per_day": 1000}, "virustotal": {"per_minute": 4}},
}


def make_ctx(
    ip: str = "8.8.8.8",
    event_type: str = "login_failed",
    ip_class: IPClass = IPClass.PUBLIC,
) -> PipelineContext:
    now = datetime(2026, 10, 5, 3, 12, 44, tzinfo=UTC)
    event = NormalizedEvent(
        sensor_id="ssh-01",
        sensor_type="honeypot_ssh",
        timestamp=now,
        src_ip=ip,
        event_type=event_type,
        ip_class=ip_class,
        received_at=now,
        sensor_zone="dmz",
        sensor_status=SensorStatus.ACTIVE,
    )
    return PipelineContext(event=event)


class FakeExternal(ExternalThreatIntelAdapter):
    """Scriptable external adapter: returns `data` or raises `error`; counts calls."""

    name: ClassVar[str] = "fake"
    tier: ClassVar[Tier] = Tier.PRIMARY
    default_cache_ttl_seconds: ClassVar[int] = 600
    default_rate_limits: ClassVar[dict[str, int]] = {"per_minute": 100}

    def __init__(self, data: dict[str, Any] | None = None, error: Exception | None = None) -> None:
        self.data = data if data is not None else {"abuse_confidence": 50, "total_reports": 3}
        self.error = error
        self.calls: list[str] = []
        self.cache_ttl_seconds = self.default_cache_ttl_seconds

    async def _query(self, ip: str) -> ProviderResult:
        self.calls.append(ip)
        if self.error is not None:
            raise self.error
        return self.result(ProviderStatus.OK, **self.data)

    def is_negative(self, result: ProviderResult) -> bool:
        return result.data.get("total_reports") == 0


class FakePrimary(FakeExternal):
    name: ClassVar[str] = "abuseipdb"
    tier: ClassVar[Tier] = Tier.PRIMARY


class FakeSecondary(FakeExternal):
    name: ClassVar[str] = "virustotal"
    tier: ClassVar[Tier] = Tier.SECONDARY

    def __init__(self, data: dict[str, Any] | None = None, error: Exception | None = None) -> None:
        super().__init__(data or {"malicious_ratio": 0.1, "total_engines": 90}, error)


class FakeLocal(ThreatIntelAdapter):
    name: ClassVar[str] = "geoip"
    tier: ClassVar[Tier] = Tier.LOCAL
    provides_reputation: ClassVar[bool] = False

    async def lookup(self, ip: str) -> ProviderResult:
        return self.result(ProviderStatus.OK, country="XX", asn=64500)


def failure(status: ProviderStatus = ProviderStatus.ERROR) -> ProviderError:
    return ProviderError(status, "http_500", counts_as_failure=True)
