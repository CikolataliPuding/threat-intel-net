"""Normalizer — the entry stage of the pipeline (PROJECT_SPEC Section 13.1).

RawEvent (already validated by the consumer, step 1) -> NormalizedEvent + PipelineContext:
2. canonical IP and `ip_class`
3. timestamp in UTC; events from the future (beyond the policy's clock-skew limit) are rejected
4. duplicate `event_id` -> None (idempotency, Rule 7)
5. whitelist: static CIDRs from the policy + the dynamic list from the panel
6. `received_at`; zone, status and type come from the sensor REGISTRY, never from the event
   (Rule 14); `user_id` must equal `sensor_id` (T-12); `source_confidence` from the policy,
   0 for a sensor that is not allowed to score
7. sliding windows updated with `event_id` / `sensor_id` as members (idempotent on redelivery)

All I/O goes through the ports below, so the logic is tested without Redis or PostgreSQL.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID

from threatnet_shared.enums import IPClass, SensorStatus
from threatnet_shared.schemas import NormalizedEvent, PolicyConfig, RawEvent

from ..clock import Clock
from ..pipeline import IndicatorSnapshot, PipelineContext, WindowSnapshot

log = logging.getLogger(__name__)

# Sensors whose events are recorded but never scored (Section 12.1, 13.1 step 6).
_NOT_SCORING = {SensorStatus.QUARANTINED, SensorStatus.DISABLED, SensorStatus.REJECTED}
# Zone recorded for an event whose sensor is not in the registry; it never reaches a zone rule,
# because such a sensor is treated as quarantined (source_confidence 0, Section 13.4 rule 2).
UNKNOWN_ZONE = "unknown"


class EventRejected(Exception):
    """The event must not enter the pipeline (Section 21: invalid -> DLQ, clock skew, T-12)."""

    def __init__(self, reason: str, *, security_alert: bool = False) -> None:
        super().__init__(reason)
        self.reason = reason
        self.security_alert = security_alert


@dataclass(frozen=True)
class SensorRecord:
    sensor_type: str
    zone: str
    status: SensorStatus


class SensorRegistry(Protocol):
    async def lookup(self, sensor_id: str) -> SensorRecord | None: ...


class ProcessedEvents(Protocol):
    async def is_processed(self, event_id: UUID) -> bool: ...


class DynamicWhitelist(Protocol):
    async def contains(self, ip: str) -> bool: ...


class WindowStore(Protocol):
    async def add(
        self, ip: str, event_id: UUID, sensor_id: str, event_type: str, ts: datetime
    ) -> WindowSnapshot:
        """Count the event (idempotent per `event_id`) and return the IP's windows."""


class IndicatorStore(Protocol):
    async def snapshot(self, ip: str) -> IndicatorSnapshot | None:
        """Read-only view for scoring; the decision step re-checks it under the row lock (13.4)."""


def classify_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> IPClass:
    """Only `public` addresses may ever reach an external service (FR-06, Rule 5)."""
    if (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    ):
        return IPClass.RESERVED
    if addr.is_private:
        return IPClass.PRIVATE
    if addr.is_global:
        return IPClass.PUBLIC
    return IPClass.RESERVED  # e.g. shared address space 100.64.0.0/10: neither private nor global


class Normalizer:
    name = "normalizer"

    def __init__(
        self,
        policy: Callable[[], PolicyConfig],
        registry: SensorRegistry,
        processed: ProcessedEvents,
        whitelist: DynamicWhitelist,
        windows: WindowStore,
        indicators: IndicatorStore,
        clock: Clock,
    ) -> None:
        self._policy = policy
        self._registry = registry
        self._processed = processed
        self._whitelist = whitelist
        self._windows = windows
        self._indicators = indicators
        self._clock = clock

    async def normalize(self, raw: RawEvent, amqp_user_id: str | None) -> PipelineContext | None:
        policy = self._policy()  # one policy version for the whole event (Section 17.3)
        now = datetime.fromtimestamp(self._clock(), UTC)

        # Step 6, checked first: an impersonating sensor gets nothing processed (T-12).
        if amqp_user_id != raw.sensor_id:
            raise EventRejected("user_id_mismatch", security_alert=True)

        try:
            addr = ipaddress.ip_address(raw.src_ip)
        except ValueError as exc:
            raise EventRejected("invalid_src_ip") from exc
        ip = str(addr)

        ts = raw.timestamp if raw.timestamp.tzinfo else raw.timestamp.replace(tzinfo=UTC)
        ts = ts.astimezone(UTC)
        if ts > now + timedelta(seconds=policy.normalization.max_clock_skew_seconds):
            raise EventRejected("clock_skew")

        if await self._processed.is_processed(raw.event_id):
            log.info(
                "duplicate event dropped", extra={"extra_fields": {"event_id": str(raw.event_id)}}
            )
            return None

        whitelisted = any(
            addr in net for net in policy.whitelist_static
        ) or await self._whitelist.contains(ip)

        record = await self._registry.lookup(raw.sensor_id)
        if record is None:
            # Not registered yet (no heartbeat seen): treated as quarantined (Section 12.3).
            record = SensorRecord(raw.sensor_type, UNKNOWN_ZONE, SensorStatus.QUARANTINED)
        if record.status in _NOT_SCORING:
            confidence = 0.0
        else:
            table = policy.scoring.source_confidence
            confidence = table.get(record.sensor_type, table["default"])

        event = NormalizedEvent.model_validate(
            raw.model_dump()
            | {
                "src_ip": ip,
                "timestamp": ts,
                "ip_class": classify_ip(addr),
                "received_at": now,
                "sensor_zone": record.zone,
                "sensor_status": record.status,
                "is_whitelisted": whitelisted,
                "source_confidence": confidence,
            }
        )
        window = await self._windows.add(ip, raw.event_id, raw.sensor_id, raw.event_type, ts)
        indicator = await self._indicators.snapshot(ip)
        return PipelineContext(event=event, window=window, policy=policy, indicator=indicator)
