"""OpenSSH ``auth.log`` -> RawEvent (PROJECT_SPEC Section 25, FR-19, ADR-013).

The optional secondary sensor (``sensor_type = auth_log``, ``source_confidence = 0.5``): a real
server's authentication log. Only sshd lines that report a rejected login become events:

    Failed password for [invalid user] <user> from <ip> port <port> ssh2   -> login_failed
    Invalid user <user> from <ip> [port <port>]                            -> login_failed

Everything else (sessions opened, disconnects, other daemons) returns ``None`` (Section 21,
"Sensor parser" row). ``auth.log`` never contains the attempted password, so there is nothing to
mask; ``details`` carries only the username and whether the account exists.

Timestamps: classic syslog lines have no year and no zone (``Oct 10 09:00:01``). The parser
assumes UTC and the current year (the previous year if that would put the line in the future).
RFC 3339 timestamps (``2026-10-10T09:00:01.123456+03:00``, the Ubuntu default) carry their own
zone and are used as written.

The log does not name the sensor, so the sensor id is configuration (``SENSOR_ID``, Section 17.1).
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from threatnet_shared.enums import EventType, SensorType
from threatnet_shared.schemas import RawEvent

from .base import Parser

_LINE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)"
    r"\s+\S+\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_FAILED_PASSWORD = re.compile(
    r"^Failed password for (?P<invalid>invalid user )?(?P<user>\S*) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
_INVALID_USER = re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?")
_SYSLOG_TS = "%Y %b %d %H:%M:%S"


def _utc_now() -> datetime:
    return datetime.now(UTC)


class AuthLogParser(Parser):
    sensor_type = SensorType.AUTH_LOG.value

    def __init__(
        self,
        sensor_id: str | None = None,
        *,
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        resolved = sensor_id or os.environ.get("SENSOR_ID", "")
        if not resolved:
            raise ValueError("AuthLogParser needs a sensor id (argument or SENSOR_ID)")
        self._sensor_id = resolved
        self._now = now

    def _timestamp(self, text: str) -> datetime | None:
        if text[0].isdigit():
            try:
                parsed = datetime.fromisoformat(text)
            except ValueError:
                return None
            return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)
        now = self._now()
        for year in (now.year, now.year - 1):
            try:
                candidate = datetime.strptime(f"{year} {' '.join(text.split())}", _SYSLOG_TS)
            except ValueError:
                return None
            candidate = candidate.replace(tzinfo=UTC)
            if candidate <= now + timedelta(days=1):
                return candidate
        return None

    def parse(self, line: str) -> RawEvent | None:
        match = _LINE.match(line.strip())
        if match is None:
            return None
        message = match.group("msg")
        found = _FAILED_PASSWORD.match(message) or _INVALID_USER.match(message)
        if found is None:
            return None

        try:
            src_ip = str(ipaddress.ip_address(found.group("ip")))
        except ValueError:
            return None
        timestamp = self._timestamp(match.group("ts"))
        if timestamp is None:
            return None

        invalid_user = message.startswith("Invalid user") or bool(found.groupdict().get("invalid"))
        port = found.group("port")
        return RawEvent(
            sensor_id=self._sensor_id,
            sensor_type=self.sensor_type,
            timestamp=timestamp,
            src_ip=src_ip,
            src_port=int(port) if port else None,
            event_type=EventType.LOGIN_FAILED,
            details={"username": found.group("user"), "invalid_user": invalid_user},
        )
