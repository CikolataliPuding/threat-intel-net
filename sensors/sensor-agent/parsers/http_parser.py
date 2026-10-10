"""HTTP honeypot access log -> RawEvent (PROJECT_SPEC Sections 6 and 10.1, FR-01, ADR-013).

Input: one JSON line written by ``sensors/http-honeypot/honeypot_app.py``.
The honeypot decides the event type (``http_probe``, ``http_exploit_attempt`` or
``login_failed``, see ``honeypot_classify.py``); this parser maps the line to the common
``RawEvent`` schema and does the one thing the honeypot must not do: it masks the password
(Section 20.2, ``masking.py``). The plaintext password is never copied into the event.

Only a fixed set of fields is copied into ``details``; anything else in the line is dropped, so a
new honeypot field cannot leak into the broker by accident (Rule 15).

``parse`` returns ``None`` for lines that cannot become an event (blank, not JSON, no source IP,
no valid timestamp, no sensor id). See the "Sensor parser" row of Section 21.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from masking import mask_password
from threatnet_shared.enums import EventType, SensorType
from threatnet_shared.schemas import RawEvent

from .base import Parser

# Fields copied from the honeypot line into RawEvent.details (password handled separately).
DETAIL_FIELDS = ("method", "path", "query", "user_agent", "username", "body_truncated")


def _as_int(value: Any) -> int | None:
    # bool is an int subclass; a port is never a bool.
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


class HttpParser(Parser):
    sensor_type = SensorType.HONEYPOT_HTTP.value

    def parse(self, line: str) -> RawEvent | None:
        text = line.strip()
        if not text:
            return None
        try:
            record = json.loads(text)
        except ValueError:
            return None
        if not isinstance(record, dict):
            return None

        sensor_id = record.get("sensor")
        src_ip = record.get("src_ip")
        timestamp = _timestamp(record.get("ts"))
        if not (isinstance(sensor_id, str) and sensor_id):
            return None
        if not (isinstance(src_ip, str) and src_ip):
            return None
        if timestamp is None:
            return None

        details: dict[str, Any] = {k: record[k] for k in DETAIL_FIELDS if k in record}

        rules = record.get("rules")
        if isinstance(rules, list) and rules:
            details["rules"] = [str(rule) for rule in rules]

        password = record.get("password")
        if isinstance(password, str):
            details.update(mask_password(password))

        # The honeypot sets the type. If it is missing the line still tells us what it was:
        # a password means a login attempt, anything else is a probe.
        event_type = record.get("event_type")
        if not (isinstance(event_type, str) and event_type):
            event_type = (
                EventType.LOGIN_FAILED if "password_hmac" in details else EventType.HTTP_PROBE
            )

        return RawEvent(
            sensor_id=sensor_id,
            sensor_type=self.sensor_type,
            timestamp=timestamp,
            src_ip=src_ip,
            src_port=_as_int(record.get("src_port")),
            dst_port=_as_int(record.get("dst_port")),
            event_type=str(event_type),
            details=details,
        )
