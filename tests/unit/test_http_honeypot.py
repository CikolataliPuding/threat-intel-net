"""Unit tests: HTTP honeypot app (FR-01, T-03, T-09; honeypot_app.py).

The passwords used here are SYNTHETIC and exist only as test input (Rule 15).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sensors" / "http-honeypot"))
sys.path.insert(0, str(ROOT / "sensors" / "sensor-agent"))

import honeypot_app
from parsers.http_parser import HttpParser

CLIENT = ("203.0.113.5", 51234)
PASSWORD = "Spring2026!"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PASSWORD_HMAC_KEY", "test-key")
    monkeypatch.setenv("SENSOR_ID", "http-test")
    monkeypatch.setenv("HTTP_HONEYPOT_PUBLIC_PORT", "80")


@pytest.fixture
def log_path(tmp_path: Path) -> Path:
    return tmp_path / "logs" / "access.json"


@pytest.fixture
def client(log_path: Path) -> TestClient:
    return TestClient(honeypot_app.create_app(log_path), client=CLIENT)


def records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_env_decoy_is_served_and_logged_as_probe(client: TestClient, log_path: Path) -> None:
    response = client.get("/.env", headers={"user-agent": "curl/8.5.0"})
    assert response.status_code == 200
    assert "DB_PASSWORD=changeme-decoy" in response.text
    [record] = records(log_path)
    assert record["event_type"] == "http_probe"
    assert record["sensor"] == "http-test"
    assert record["src_ip"] == CLIENT[0]
    assert record["src_port"] == CLIENT[1]
    assert record["dst_port"] == 80
    assert record["path"] == "/.env"
    assert record["user_agent"] == "curl/8.5.0"


@pytest.mark.parametrize("path", ["/admin", "/admin/", "/wp-login.php"])
def test_login_pages_are_served(client: TestClient, log_path: Path, path: str) -> None:
    response = client.get(path)
    assert response.status_code == 200
    assert "<form" in response.text
    [record] = records(log_path)
    assert record["event_type"] == "http_probe"


def test_unknown_path_is_a_logged_404(client: TestClient, log_path: Path) -> None:
    response = client.get("/phpmyadmin/index.php")
    assert response.status_code == 404
    [record] = records(log_path)
    assert record["event_type"] == "http_probe"
    assert record["path"] == "/phpmyadmin/index.php"


@pytest.mark.parametrize(
    ("path", "fields"),
    [
        ("/wp-login.php", {"log": "admin", "pwd": PASSWORD}),
        ("/admin", {"username": "admin", "password": PASSWORD}),
    ],
)
def test_credential_post_is_login_failed_and_never_echoed(
    client: TestClient, log_path: Path, path: str, fields: dict[str, str]
) -> None:
    response = client.post(path, data=fields)
    assert response.status_code == 200
    assert PASSWORD not in response.text  # the page never reflects what was sent
    [record] = records(log_path)
    assert record["event_type"] == "login_failed"
    assert record["username"] == "admin"
    assert record["password"] == PASSWORD  # sensor-local input, masked by the parser


def test_exploit_attempt_lists_the_matching_rules(client: TestClient, log_path: Path) -> None:
    client.get("/index.php", params={"file": "../../etc/passwd"})
    [record] = records(log_path)
    assert record["event_type"] == "http_exploit_attempt"
    assert set(record["rules"]) == {"path_traversal", "local_file_inclusion"}


def test_exploit_pattern_in_a_login_form_is_an_exploit_attempt(
    client: TestClient, log_path: Path
) -> None:
    client.post("/admin", data={"username": "admin' OR '1'='1", "password": PASSWORD})
    [record] = records(log_path)
    assert record["event_type"] == "http_exploit_attempt"
    assert record["rules"] == ["sql_injection"]


def test_x_forwarded_for_is_not_trusted(client: TestClient, log_path: Path) -> None:
    client.get("/admin", headers={"x-forwarded-for": "198.51.100.77"})
    [record] = records(log_path)
    assert record["src_ip"] == CLIENT[0]


def test_server_header_does_not_reveal_the_framework(client: TestClient) -> None:
    for response in (client.get("/admin"), client.get("/.env"), client.get("/nope")):
        assert response.headers["server"] == honeypot_app.SERVER_HEADER
        assert "uvicorn" not in response.headers["server"].lower()


def test_no_documentation_endpoints(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_oversized_body_is_cut_and_flagged(client: TestClient, log_path: Path) -> None:
    body = "log=admin&pwd=" + "A" * (honeypot_app.MAX_BODY_BYTES * 2)
    client.post(
        "/wp-login.php",
        content=body,
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    [record] = records(log_path)
    assert record["body_truncated"] is True
    assert len(record["password"]) <= honeypot_app.MAX_CREDENTIAL_CHARS


def test_logged_fields_are_truncated(client: TestClient, log_path: Path) -> None:
    client.get("/x", params={"q": "b" * 5000}, headers={"user-agent": "u" * 5000})
    [record] = records(log_path)
    assert len(record["query"]) <= honeypot_app.MAX_FIELD_CHARS
    assert len(record["user_agent"]) <= honeypot_app.MAX_FIELD_CHARS


def test_non_form_body_is_not_parsed_for_credentials(client: TestClient, log_path: Path) -> None:
    client.post("/wp-login.php", json={"log": "admin", "pwd": PASSWORD})
    [record] = records(log_path)
    assert record["event_type"] == "http_probe"
    assert "password" not in record


def test_end_to_end_log_line_becomes_a_masked_raw_event(client: TestClient, log_path: Path) -> None:
    client.post(
        "/wp-login.php",
        data={"log": "admin", "pwd": PASSWORD},
        headers={"user-agent": "python-requests/2.32.0"},
    )
    line = log_path.read_text(encoding="utf-8").splitlines()[0]
    event = HttpParser().parse(line)
    assert event is not None
    assert event.sensor_id == "http-test"
    assert event.sensor_type == "honeypot_http"
    assert event.event_type == "login_failed"
    assert event.src_ip == CLIENT[0]
    assert event.dst_port == 80
    assert event.details["username"] == "admin"
    assert event.details["password_masked"] == "S*********!"
    assert PASSWORD not in event.model_dump_json()
    assert "password" not in event.details
