"""HTTP honeypot: a fake admin panel (PROJECT_SPEC Sections 6 and 7.2, FR-01).

Decoy endpoints: ``/admin``, ``/wp-login.php`` and ``/.env``. Every other path is a plain 404.
EVERY request is written as one JSON line to the access log; the sensor agent tails that file
and ``parsers/http_parser.py`` turns each line into a ``RawEvent`` (ADR-013, normalization at
the edge).

Access log line (``HTTP_HONEYPOT_LOG_PATH``)::

    {"ts": "...Z", "sensor": "http-01", "src_ip": "...", "src_port": 51234, "dst_port": 80,
     "event_type": "login_failed", "rules": [], "method": "POST", "path": "/wp-login.php",
     "query": "", "user_agent": "...", "username": "admin", "password": "..."}

DECISION (#43, agreed with the project owner): the credential fields of a login POST are
written to this access log in clear, exactly like Cowrie writes the password into
``cowrie.json``. The sensor agent masks them in the parser (Section 20.2, ``masking.py``), and
the HMAC key exists only on the agent (Section 20.2). The access log is therefore sensor-local
INPUT: it must stay on a volume shared only with the agent and is never published or shipped.
Section 26 (QS-11) reads as if logs could never contain a password; this is raised as an open
decision in Section 36.

Security notes:
* ``X-Forwarded-For`` is NOT trusted; the source IP is the TCP peer (T-03, anti-spoofing).
* Request bodies are read up to ``MAX_BODY_BYTES`` and every logged field is truncated, so the
  honeypot cannot be used to fill the disk with one request.
* The decoy ``.env`` file contains obviously fake values only (no real secret, Rule 4).
* The honeypot makes no outbound connection (T-09) and imports nothing from the shared package.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from honeypot_classify import classify
from starlette.concurrency import run_in_threadpool

MAX_BODY_BYTES = 8192
MAX_FIELD_CHARS = 512
MAX_CREDENTIAL_CHARS = 128

LOGIN_PATHS = frozenset({"/admin", "/wp-login.php"})
USERNAME_FIELDS = ("log", "username", "user", "email")
PASSWORD_FIELDS = ("pwd", "password", "pass", "passwd")

# Looks like a common Apache/Debian host; uvicorn's own ``server`` header is turned off in the
# Dockerfile because it would give the honeypot away (Section 9.2, believability).
SERVER_HEADER = "Apache/2.4.57 (Debian)"

DEFAULT_LOG_PATH = "/var/log/http-honeypot/access.json"
DEFAULT_PUBLIC_PORT = 80
DEFAULT_SENSOR_ID = "http-01"

ENV_DECOY = """APP_NAME=intranet
APP_ENV=production
APP_DEBUG=false
DB_CONNECTION=mysql
DB_HOST=db-backup-02
DB_PORT=3306
DB_DATABASE=intranet
DB_USERNAME=intranet_app
DB_PASSWORD=changeme-decoy
MAIL_HOST=smtp.internal
"""

LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{title}</title></head>
<body><h1>{title}</h1>{message}
<form method="post" action="{action}">
<label>Username <input type="text" name="{user_field}"></label><br>
<label>Password <input type="password" name="{pass_field}"></label><br>
<button type="submit">Log in</button>
</form></body></html>
"""


class AccessLog:
    """Append-only JSON-lines writer, safe for concurrent requests."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, separators=(",", ":"), ensure_ascii=True)
        with self._lock, self._path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")


def _clip(value: str, limit: int = MAX_FIELD_CHARS) -> str:
    return value[:limit]


async def _read_body(request: Request) -> tuple[bytes, bool]:
    """Read at most ``MAX_BODY_BYTES``; the second item says whether the body was cut."""
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_BODY_BYTES:
            keep = MAX_BODY_BYTES - (size - len(chunk))
            chunks.append(chunk[: max(keep, 0)])
            return b"".join(chunks), True
        chunks.append(chunk)
    return b"".join(chunks), False


def _form_fields(body: bytes, content_type: str) -> dict[str, str]:
    if "application/x-www-form-urlencoded" not in content_type.lower():
        return {}
    text = body.decode("utf-8", errors="replace")
    return {key.lower(): value for key, value in parse_qsl(text, keep_blank_values=True)}


def _first(fields: dict[str, str], names: tuple[str, ...]) -> str | None:
    for name in names:
        if name in fields:
            return fields[name]
    return None


def _html(title: str, action: str, user_field: str, pass_field: str, message: str = "") -> Response:
    page = LOGIN_PAGE.format(
        title=title,
        action=action,
        user_field=user_field,
        pass_field=pass_field,
        message=message,
    )
    return HTMLResponse(page, headers={"Server": SERVER_HEADER})


def _decoy_response(method: str, path: str, failed_login: bool) -> Response:
    """The page an attacker sees. Nothing here ever echoes request data back."""
    if path == "/.env" and method in {"GET", "HEAD"}:
        return PlainTextResponse(ENV_DECOY, headers={"Server": SERVER_HEADER})
    if path == "/wp-login.php":
        message = "<p>ERROR: Invalid username or password.</p>" if failed_login else ""
        return _html("Log In", "/wp-login.php", "log", "pwd", message)
    if path == "/admin":
        message = "<p>Invalid credentials.</p>" if failed_login else ""
        return _html("Administration", "/admin", "username", "password", message)
    return HTMLResponse(
        "<html><head><title>404 Not Found</title></head>"
        "<body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body>"
        "</html>",
        status_code=404,
        headers={"Server": SERVER_HEADER},
    )


def create_app(log_path: Path | None = None) -> FastAPI:
    """Build the honeypot. ``log_path`` is only overridden in tests."""
    resolved = log_path or Path(os.environ.get("HTTP_HONEYPOT_LOG_PATH", DEFAULT_LOG_PATH))
    sensor_id = os.environ.get("SENSOR_ID", DEFAULT_SENSOR_ID)
    public_port = int(os.environ.get("HTTP_HONEYPOT_PUBLIC_PORT", DEFAULT_PUBLIC_PORT))
    access_log = AccessLog(resolved)

    # No OpenAPI or docs routes: they would be extra, unrealistic endpoints.
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.api_route(
        "/{full_path:path}",
        methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    )
    async def handle(request: Request, full_path: str) -> Response:
        method = request.method
        path = request.url.path.rstrip("/") or "/"
        query = request.url.query
        user_agent = request.headers.get("user-agent", "")

        body, truncated = await _read_body(request)
        fields = _form_fields(body, request.headers.get("content-type", ""))
        username = _first(fields, USERNAME_FIELDS)
        password = _first(fields, PASSWORD_FIELDS)
        has_credentials = method == "POST" and path in LOGIN_PATHS and password is not None

        parts = [request.url.path, query, user_agent, *fields.values()]
        event_type, rules = classify(parts=parts, has_credentials=has_credentials)

        client = request.client
        if client is not None:
            record: dict[str, Any] = {
                "ts": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "sensor": sensor_id,
                "src_ip": client.host,
                "src_port": client.port,
                "dst_port": public_port,
                "event_type": event_type,
                "rules": rules,
                "method": method,
                "path": _clip(request.url.path),
                "query": _clip(query),
                "user_agent": _clip(user_agent),
            }
            if username is not None:
                record["username"] = _clip(username, MAX_CREDENTIAL_CHARS)
            if password is not None:
                record["password"] = _clip(password, MAX_CREDENTIAL_CHARS)
            if truncated:
                record["body_truncated"] = True
            await run_in_threadpool(access_log.write, record)

        return _decoy_response(method, path, failed_login=has_credentials)

    return app
