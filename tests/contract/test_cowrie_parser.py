"""Contract test: Cowrie parser output contains no plaintext password (NFR-11, Rule 15).

The password in the fixture is SYNTHETIC and exists only as parser input.
xfail(strict) until the parser is written — once it passes, remove the marker.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sensors" / "sensor-agent"))

from parsers.cowrie_parser import CowrieParser

FIXTURE = ROOT / "tests" / "fixtures" / "cowrie" / "login_failed.json"


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PASSWORD_HMAC_KEY", "test-key")


@pytest.mark.xfail(raises=NotImplementedError, strict=True, reason="TODO(spec: Section 10.1)")
def test_login_failed_has_no_plaintext_password() -> None:
    line = FIXTURE.read_text().strip()
    plaintext = json.loads(line)["password"]
    event = CowrieParser().parse(line)
    assert event is not None
    assert event.event_type == "login_failed"
    assert plaintext not in event.model_dump_json()
    assert set(event.details) >= {"password_masked", "password_hmac", "password_length"}
    assert "password" not in event.details
