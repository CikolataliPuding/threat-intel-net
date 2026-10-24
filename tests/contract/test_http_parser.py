"""Contract test: HTTP honeypot log -> RawEvent (PROJECT_SPEC Sections 10.1, 20.2, 29; FR-01, NFR-11).

Golden file: tests/fixtures/http/access.jsonl (honeypot log lines) must parse into exactly
tests/fixtures/http/expected_raw_events.json (``event_id`` is random and left out).
The passwords in the fixture are SYNTHETIC and exist only as parser input (Rule 15).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sensors" / "sensor-agent"))
sys.path.insert(0, str(ROOT / "tools"))

from gen_json_schema import OUT_DIR
from masking import MaskingKeyError
from parsers.http_parser import HttpParser

FIXTURES = ROOT / "tests" / "fixtures" / "http"
LINES = (FIXTURES / "access.jsonl").read_text(encoding="utf-8").splitlines()
EXPECTED: list[dict[str, Any]] = json.loads(
    (FIXTURES / "expected_raw_events.json").read_text(encoding="utf-8")
)
HMAC_KEY = "test-key"
HMAC_PLACEHOLDER = "hmac_fixture_value_not_a_real_secret"
PLAINTEXT_PASSWORDS = ("Winter2026!", "x1y2z3q9")


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PASSWORD_HMAC_KEY", HMAC_KEY)


def _validator() -> Draft202012Validator:
    schema = json.loads((OUT_DIR / "raw_event.schema.json").read_text(encoding="utf-8"))
    return Draft202012Validator(schema)


def test_fixture_and_golden_file_have_the_same_length() -> None:
    assert len(LINES) == len(EXPECTED) > 0


@pytest.mark.parametrize("index", range(len(LINES)))
def test_golden_file(index: int) -> None:
    event = HttpParser().parse(LINES[index])
    assert event is not None
    produced = event.model_dump(mode="json", exclude={"event_id"})
    if "password_hmac" in produced["details"]:
        # The golden file holds a placeholder, not a 64-hex digest (gitleaks false positive,
        # see tests/fixtures/messages). The real digest is checked below against HMAC_KEY.
        assert re.fullmatch(r"[0-9a-f]{64}", produced["details"]["password_hmac"])
        produced["details"]["password_hmac"] = HMAC_PLACEHOLDER
    assert produced == EXPECTED[index]


@pytest.mark.parametrize("index", range(len(LINES)))
def test_output_validates_against_raw_event_json_schema(index: int) -> None:
    event = HttpParser().parse(LINES[index])
    assert event is not None
    _validator().validate(json.loads(event.model_dump_json()))


def test_the_three_event_types_of_the_honeypot_are_covered() -> None:
    types = {e["event_type"] for e in EXPECTED}
    assert types == {"http_probe", "http_exploit_attempt", "login_failed"}
    assert {e["sensor_type"] for e in EXPECTED} == {"honeypot_http"}


def test_no_plaintext_password_in_any_event() -> None:
    parser = HttpParser()
    for line in LINES:
        event = parser.parse(line)
        assert event is not None
        dumped = event.model_dump_json()
        for plaintext in PLAINTEXT_PASSWORDS:
            assert plaintext not in dumped
        assert "password" not in event.details


def test_password_is_masked_with_the_documented_hmac() -> None:
    event = HttpParser().parse(LINES[2])
    assert event is not None
    expected = hmac.new(HMAC_KEY.encode(), b"Winter2026!", hashlib.sha256).hexdigest()
    assert event.details["password_hmac"] == expected
    assert event.details["password_masked"] == "W*********!"
    assert event.details["password_length"] == 11


def test_every_password_in_the_fixture_has_the_documented_hmac() -> None:
    seen = 0
    for line in LINES:
        record = json.loads(line)
        if "password" not in record:
            continue
        event = HttpParser().parse(line)
        assert event is not None
        expected = hmac.new(HMAC_KEY.encode(), record["password"].encode(), hashlib.sha256)
        assert event.details["password_hmac"] == expected.hexdigest()
        seen += 1
    assert seen == len(PLAINTEXT_PASSWORDS)


def test_unknown_fields_are_not_copied_into_details() -> None:
    record = json.loads(LINES[0])
    record["secret_extra"] = "must-not-leak"
    event = HttpParser().parse(json.dumps(record))
    assert event is not None
    assert "must-not-leak" not in event.model_dump_json()


def test_missing_event_type_is_derived_from_the_line() -> None:
    probe = json.loads(LINES[0])
    probe.pop("event_type")
    login = json.loads(LINES[2])
    login.pop("event_type")
    parser = HttpParser()
    probe_event = parser.parse(json.dumps(probe))
    login_event = parser.parse(json.dumps(login))
    assert probe_event is not None
    assert probe_event.event_type == "http_probe"
    assert login_event is not None
    assert login_event.event_type == "login_failed"


def test_naive_timestamp_is_treated_as_utc() -> None:
    record = json.loads(LINES[0])
    record["ts"] = "2026-10-10T09:00:01.120"
    event = HttpParser().parse(json.dumps(record))
    assert event is not None
    offset = event.timestamp.utcoffset()
    assert offset is not None
    assert offset.total_seconds() == 0


@pytest.mark.parametrize(
    "line",
    [
        "",
        "   ",
        "not json at all",
        "[]",
        '"just a string"',
        '{"ts":"2026-10-10T09:00:01Z","sensor":"http-01"}',  # no src_ip
        '{"ts":"2026-10-10T09:00:01Z","src_ip":"172.30.0.15"}',  # no sensor
        '{"ts":"yesterday","sensor":"http-01","src_ip":"172.30.0.15"}',  # bad timestamp
        '{"sensor":"http-01","src_ip":"172.30.0.15"}',  # no timestamp
    ],
)
def test_lines_that_cannot_become_an_event_return_none(line: str) -> None:
    assert HttpParser().parse(line) is None


def test_missing_hmac_key_stops_the_parser_instead_of_leaking(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PASSWORD_HMAC_KEY")
    with pytest.raises(MaskingKeyError):
        HttpParser().parse(LINES[2])
