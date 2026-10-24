"""Lab bootstrap (Sections 12.2, 12.3): broker users and approved lab sensors.

    python tools/lab_setup.py

1. Through the RabbitMQ management API (admin from `.env`):
   - user `engine` (password from RABBITMQ_URL), full rights on the vhost;
   - one user per lab sensor, write-only on `threatnet.events`, topic-restricted to
     `event.<own type>.*` and `sensor.heartbeat.<own id>` (Section 12.2).
2. In Redis: every lab sensor registered as ACTIVE with its zone, as if an administrator had
   approved it (UC-07). The real registry (#46) and `tools/sensor_admin.py` (#47) replace this.

Lab only: never point it at anything outside the lab (Rule 12).
"""

from __future__ import annotations

import re
import sys

import httpx
from _lab import HOST, LAB_SENSORS, REDIS_URL, engine_credentials, read_env
from redis import Redis

VHOST = "%2F"


def put(client: httpx.Client, path: str, body: dict[str, str]) -> None:
    response = client.put(f"/api/{path}", json=body)
    if response.status_code not in (200, 201, 204):
        raise SystemExit(f"PUT /api/{path} failed: {response.status_code} {response.text}")


def main() -> int:
    env = read_env()
    engine_user, engine_password = engine_credentials(env)
    sensor_password = env.get("LAB_SENSOR_PASSWORD", "")
    if not sensor_password:
        raise SystemExit("LAB_SENSOR_PASSWORD is empty in .env")
    auth = (env["RABBITMQ_ADMIN_USER"], env["RABBITMQ_ADMIN_PASSWORD"])
    with httpx.Client(base_url=f"http://{HOST}:15672", auth=auth, timeout=10) as client:
        put(client, f"users/{engine_user}", {"password": engine_password, "tags": ""})
        put(
            client,
            f"permissions/{VHOST}/{engine_user}",
            {"configure": ".*", "write": ".*", "read": ".*"},
        )
        for sensor_id, (sensor_type, _zone) in LAB_SENSORS.items():
            put(client, f"users/{sensor_id}", {"password": sensor_password, "tags": ""})
            put(
                client,
                f"permissions/{VHOST}/{sensor_id}",
                {"configure": "^$", "write": r"^threatnet\.events$", "read": "^$"},
            )
            topics = rf"^(event\.{re.escape(sensor_type)}\..+|sensor\.heartbeat\.{re.escape(sensor_id)})$"
            put(
                client,
                f"topic-permissions/{VHOST}/{sensor_id}",
                {"exchange": "threatnet.events", "write": topics, "read": "^$"},
            )
    redis = Redis.from_url(REDIS_URL)
    for sensor_id, (sensor_type, zone) in LAB_SENSORS.items():
        redis.hset(
            f"sensor:{sensor_id}",
            mapping={"sensor_type": sensor_type, "zone": zone, "status": "ACTIVE"},
        )
    sys.stdout.write(
        f"broker users: {engine_user}, {', '.join(LAB_SENSORS)}\n"
        f"registry: {len(LAB_SENSORS)} lab sensors ACTIVE\n"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
