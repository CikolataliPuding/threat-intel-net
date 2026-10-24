"""Demo scenario "Brute-force" (Section 31) without the honeypots: the sensors' RawEvents are
published straight to the broker, the way `load_gen.py` will (Section 23). Lab only (Rule 12).

    python attack-sim/demo_bruteforce.py            # 172.30.0.15 attacks three DMZ sensors
    python attack-sim/demo_bruteforce.py --insider  # also an insider touches the internal honeypot

Each sensor connects as its own broker user and sets `user_id` on every message, so the broker's
identity check (Section 12.2) is part of the demo. Passwords are masked as the agent would
(Section 20.2); no plaintext password is ever sent.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import aio_pika
from _lab import LAB_SENSORS, amqp_url, read_env
from threatnet_shared import mq
from threatnet_shared.schemas import RawEvent

ATTACKER = "172.30.0.15"
INSIDER = "10.10.5.23"
LOGIN: dict[str, object] = {"username": "root", "password_masked": "1****6", "password_length": 6}

# (sensor, event_type, details): brute force, a login, then the same IP on more sensors.
SCENARIO: list[tuple[str, str, dict[str, object]]] = [
    ("ssh-01", "login_failed", LOGIN),
    ("ssh-01", "login_failed", LOGIN),
    ("ssh-01", "login_success", LOGIN),
    ("ssh-02", "login_failed", LOGIN),
    ("ssh-02", "command", {"input": "uname -a"}),
    ("http-01", "http_exploit_attempt", {"path": "/.env", "method": "GET"}),
]


async def publish(
    password: str, sensor_id: str, src_ip: str, event_type: str, details: dict[str, object]
) -> None:
    sensor_type, _zone = LAB_SENSORS[sensor_id]
    event = RawEvent(
        sensor_id=sensor_id,
        sensor_type=sensor_type,
        timestamp=datetime.now(UTC),
        src_ip=src_ip,
        src_port=51234,
        dst_port=80 if sensor_type == "honeypot_http" else 22,
        event_type=event_type,
        details=details,
    )
    connection = await aio_pika.connect(amqp_url(sensor_id, password))
    async with connection:
        channel = await connection.channel(publisher_confirms=True)
        exchange = await channel.get_exchange(mq.EVENTS_EXCHANGE, ensure=False)
        await mq.publish(
            exchange,
            event,
            routing_key=mq.event_routing_key(sensor_type, event_type),
            user_id=sensor_id,
        )
    sys.stdout.write(f"  {sensor_id:<11} -> {event_type:<22} from {src_ip}\n")


async def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--insider", action="store_true", help="add an internal-zone contact")
    parser.add_argument("--delay", type=float, default=2.0, help="seconds between events")
    args = parser.parse_args(argv)
    password = read_env()["LAB_SENSOR_PASSWORD"]

    sys.stdout.write(f"brute force from {ATTACKER}:\n")
    for sensor_id, event_type, details in SCENARIO:
        await publish(password, sensor_id, ATTACKER, event_type, details)
        await asyncio.sleep(args.delay)
    if args.insider:
        sys.stdout.write(f"insider contact from {INSIDER}:\n")
        await publish(password, "ssh-int-01", INSIDER, "login_failed", LOGIN)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1:])))
