"""Contract test: OpenSSH auth.log -> RawEvent (PROJECT_SPEC Sections 10.1, 25; FR-19).

Golden file: tests/fixtures/authlog/auth.log must parse into exactly
tests/fixtures/authlog/expected_raw_events.json (``event_id`` is random and left out).
The "now" of the parser is fixed so the year of classic syslog lines is deterministic.
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sensors" / "sensor-agent"))
sys.path.insert(0, str(ROOT / "tools"))

from gen_json_schema import OUT_DIR
from parsers.authlog_parser import AuthLogParser

FIXTURES = ROOT / "tests" / "fixtures" / "authlog"
LINES = (FIXTURES / "auth.log").read_text(encoding="utf-8").splitlines()
EXPECTED: list[dict[str, Any]] = json.loads(
    (FIXTURES / "expected_raw_events.json").read_text(encoding="utf-8")
)
NOW = datetime(2026, 10, 10, 12, 0, tzinfo=UTC)


def _parser() -> AuthLogParser:
    return AuthLogParser("auth-01", now=lambda: NOW)


def _parse_all() -> list[Any]:
    parser = _parser()
    return [event for line in LINES if (event := parser.parse(line)) is not None]


def test_golden_file() -> None:
    produced = []
    for event in _parse_all():
        data = json.loads(event.model_dump_json())
        data.pop("event_id")
        produced.append(data)
    assert produced == EXPECTED


def test_every_event_is_valid_against_the_json_schema() -> None:
    schema = json.loads((OUT_DIR / "raw_event.schema.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    for event in _parse_all():
        validator.validate(json.loads(event.model_dump_json()))


def test_sensor_type_and_event_type() -> None:
    events = _parse_all()
    assert events
    assert {e.sensor_type for e in events} == {"auth_log"}
    assert {e.event_type for e in events} == {"login_failed"}
    assert {e.sensor_id for e in events} == {"auth-01"}


def test_no_password_field_is_ever_produced() -> None:  # Rule 15; auth.log has none to mask
    for event in _parse_all():
        assert "password" not in event.details


@pytest.mark.parametrize(
    "line",
    [
        "",
        "   ",
        "not a log line",
        "Oct 10 09:00:06 web sshd[1]: Accepted publickey for deploy from 198.51.100.20 port 1 ssh2",
        "Oct 10 09:00:08 web CRON[1]: pam_unix(cron:session): session opened for user root",
        "Oct 10 09:00:09 web sshd[1]: Failed password for root from not-an-ip port 1 ssh2",
        "Foo 99 99:99:99 web sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2",
        "Feb 30 09:00:00 web sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2",
    ],
)
def test_irrelevant_or_malformed_lines_return_none(line: str) -> None:  # Section 21
    assert _parser().parse(line) is None


def test_december_line_read_in_january_belongs_to_the_previous_year() -> None:
    parser = AuthLogParser("auth-01", now=lambda: datetime(2027, 1, 2, 8, 0, tzinfo=UTC))
    event = parser.parse(
        "Dec 31 23:59:59 web sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2"
    )
    assert event is not None
    assert event.timestamp == datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)


def test_sensor_id_comes_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENSOR_ID", "auth-07")
    event = AuthLogParser(now=lambda: NOW).parse(LINES[0])
    assert event is not None
    assert event.sensor_id == "auth-07"


def test_missing_sensor_id_is_a_startup_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SENSOR_ID", raising=False)
    with pytest.raises(ValueError):
        AuthLogParser()
