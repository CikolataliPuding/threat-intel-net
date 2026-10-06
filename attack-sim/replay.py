"""Replay demo mode (FR-18, PROJECT_SPEC Section 13.2, demo step 07:30).

Shows that the real AbuseIPDB/VirusTotal integration works although lab attackers have private
addresses. Synthetic `RawEvent`s are produced for a small list of public IPs that are known to
attack SSH; the engine enriches them like any other event. **No packet is ever sent to these
IPs**: the script only publishes messages to the lab broker (Rule 12).

Per IP, the script publishes failed logins followed by one `login_success`, so tier 0 of the
enrichment policy does not skip the external lookup (ADR-006).

Run (inside the lab, with credentials of the replay sensor, see `make sensor-add`):
    REPLAY_MODE=true SENSOR_ID=replay-01 RABBITMQ_URL=amqps://replay-01:...@rabbitmq:5671/ \
        python attack-sim/replay.py --ips replay_ips.txt --limit 10
Without a broker:
    python attack-sim/replay.py --ips replay_ips.txt --dry-run
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import os
import sys
from collections.abc import Awaitable, Callable, Iterable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from threatnet_shared.enums import EXCHANGE_EVENTS, EventType, SensorType
from threatnet_shared.schemas import RawEvent

# IP lists are read only from this directory; --ips takes a file name, not a path.
ATTACK_SIM_DIR = Path(__file__).resolve().parent
DEFAULT_SENSOR_ID = "replay-01"
FAILED_LOGINS_PER_IP = 5
USERNAMES = ("root", "admin", "ubuntu", "test", "oracle")

Publish = Callable[[str, dict[str, Any]], Awaitable[None]]


def list_file(name: str, base: Path | None = None) -> Path:
    """Resolves a bare file name inside the attack-sim directory; anything else is refused."""
    directory = (base or ATTACK_SIM_DIR).resolve()
    path = (directory / name).resolve()
    if not name or Path(name).name != name or path.parent != directory:
        raise ValueError(f"{name!r} must be a file name inside {directory}")
    return path


def load_ips(lines: Iterable[str]) -> list[str]:
    """One IP per line, `#` comments. Non-public addresses are refused: they would never be
    looked up externally, so they would prove nothing."""
    ips: list[str] = []
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        addr = ipaddress.ip_address(line)
        if not addr.is_global:
            raise ValueError(f"{line} is not a public address; replay mode needs public IPs")
        if str(addr) not in ips:
            ips.append(str(addr))
    return ips


def build_events(ips: Iterable[str], sensor_id: str, start: datetime) -> Iterator[RawEvent]:
    ts = start
    for ip in ips:
        for i in range(FAILED_LOGINS_PER_IP):
            yield RawEvent(
                sensor_id=sensor_id,
                sensor_type=SensorType.HONEYPOT_SSH,
                timestamp=ts,
                src_ip=ip,
                src_port=40000 + i,
                dst_port=22,
                event_type=EventType.LOGIN_FAILED,
                # Synthetic: no password was ever typed, so none is masked or carried.
                details={"username": USERNAMES[i % len(USERNAMES)], "replay": True},
            )
            ts += timedelta(milliseconds=200)
        yield RawEvent(
            sensor_id=sensor_id,
            sensor_type=SensorType.HONEYPOT_SSH,
            timestamp=ts,
            src_ip=ip,
            src_port=40000 + FAILED_LOGINS_PER_IP,
            dst_port=22,
            event_type=EventType.LOGIN_SUCCESS,
            details={"username": "root", "replay": True},
        )
        ts += timedelta(seconds=1)


def routing_key(event: RawEvent) -> str:
    return f"event.{event.sensor_type}.{event.event_type}"  # Section 11


async def replay(events: Iterable[RawEvent], publish: Publish, pause_seconds: float) -> int:
    count = 0
    for event in events:
        await publish(routing_key(event), event.model_dump(mode="json"))
        count += 1
        if pause_seconds:
            await asyncio.sleep(pause_seconds)
    return count


async def _broker_publish(key: str, body: dict[str, Any]) -> None:
    from threatnet_shared import mq

    await mq.publish(key, body, exchange=EXCHANGE_EVENTS)


async def _stdout_publish(key: str, body: dict[str, Any]) -> None:
    line = json.dumps({"routing_key": key, "body": body}) + "\n"
    await asyncio.to_thread(sys.stdout.write, line)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--ips", default="replay_ips.txt", help="file name inside attack-sim/ (no path)"
    )
    parser.add_argument("--limit", type=int, default=10, help="at most this many IPs")
    parser.add_argument("--pause", type=float, default=0.2, help="seconds between events")
    parser.add_argument("--dry-run", action="store_true", help="print events, publish nothing")
    args = parser.parse_args(argv)

    if not args.dry_run and os.environ.get("REPLAY_MODE", "false").lower() != "true":
        sys.stderr.write("refusing to publish: set REPLAY_MODE=true (Section 17.1)\n")
        return 2
    try:
        source = list_file(args.ips)
        ips = load_ips(source.read_text(encoding="utf-8").splitlines())[: args.limit]
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"cannot load IP list: {exc}\n")
        return 2
    sensor_id = os.environ.get("SENSOR_ID", DEFAULT_SENSOR_ID)
    events = build_events(ips, sensor_id, datetime.now(UTC))
    publish = _stdout_publish if args.dry_run else _broker_publish
    pause = 0.0 if args.dry_run else args.pause
    count = asyncio.run(replay(events, publish, pause))
    sys.stderr.write(f"replayed {count} events for {len(ips)} IPs as {sensor_id}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
