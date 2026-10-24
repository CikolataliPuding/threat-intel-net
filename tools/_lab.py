"""Shared helpers for the lab scripts that run on the host (lab_setup, watch_decisions, attack-sim).

They reach RabbitMQ and Redis through the ports compose binds to 127.0.0.1 only; the URLs spell
out the loopback address, so no remote host can be configured. Plain amqp/http is acceptable on
loopback until TLS arrives (#48). Credentials come from the local `.env` (never committed,
Section 17.1, T-10).
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import quote, urlsplit

ROOT = Path(__file__).resolve().parents[1]

# The lab sensors and their registered (authoritative) metadata, Sections 9 and 23.
LAB_SENSORS = {
    "ssh-01": ("honeypot_ssh", "dmz"),
    "ssh-02": ("honeypot_ssh", "dmz"),
    "http-01": ("honeypot_http", "dmz"),
    "ssh-int-01": ("honeypot_ssh", "internal"),
}


def read_env(path: Path = ROOT / ".env") -> dict[str, str]:
    if not path.exists():
        raise SystemExit(f"{path} not found: copy .env.example to .env and fill in the passwords")
    env: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip()
    return env


def amqp_url(user: str, password: str) -> str:
    return f"amqp://{quote(user, safe='')}:{quote(password, safe='')}@127.0.0.1:5672/"


def engine_credentials(env: dict[str, str]) -> tuple[str, str]:
    url = urlsplit(env["RABBITMQ_URL"])
    if not url.username or not url.password:
        raise SystemExit("RABBITMQ_URL in .env must contain user and password")
    return url.username, url.password


REDIS_URL = "redis://127.0.0.1:6379/0"
