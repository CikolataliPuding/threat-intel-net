"""Replay demo mode (FR-18): public IPs only, synthetic events, nothing but broker publishes."""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "attack-sim"))
sys.path.insert(0, str(ROOT / "tools"))

import refresh_replay_ips
import replay

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def test_load_ips_skips_comments_and_duplicates() -> None:
    lines = ["# header", "", "1.1.1.1", "8.8.8.8  # control", "1.1.1.1"]
    assert replay.load_ips(lines) == ["1.1.1.1", "8.8.8.8"]


@pytest.mark.parametrize("ip", ["172.30.0.15", "10.0.0.1", "127.0.0.1", "203.0.113.7"])
def test_load_ips_refuses_non_public(ip: str) -> None:
    with pytest.raises(ValueError, match="not a public"):
        replay.load_ips([ip])


def test_events_reach_external_tier() -> None:
    events = list(replay.build_events(["1.1.1.1", "8.8.8.8"], "replay-01", T0))
    per_ip = replay.FAILED_LOGINS_PER_IP + 1
    assert len(events) == 2 * per_ip
    first = events[:per_ip]
    assert {e.event_type for e in first} == {"login_failed", "login_success"}
    assert all(e.sensor_id == "replay-01" and e.src_ip == "1.1.1.1" for e in first)
    assert [e.timestamp for e in events] == sorted(e.timestamp for e in events)
    assert all("password" not in str(e.details) for e in events)
    assert replay.routing_key(first[0]) == "event.honeypot_ssh.login_failed"


async def test_replay_only_publishes() -> None:
    published: list[tuple[str, dict[str, Any]]] = []

    async def publish(key: str, body: dict[str, Any]) -> None:
        published.append((key, body))

    count = await replay.replay(replay.build_events(["1.1.1.1"], "replay-01", T0), publish, 0)
    assert count == len(published) == replay.FAILED_LOGINS_PER_IP + 1
    assert published[-1][1]["event_type"] == "login_success"


def test_refuses_to_publish_without_replay_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("REPLAY_MODE", raising=False)
    ips = tmp_path / "ips.txt"
    ips.write_text("1.1.1.1\n", encoding="utf-8")
    assert replay.main(["--ips", str(ips)]) == 2


def test_dry_run_prints_events(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ips = tmp_path / "ips.txt"
    ips.write_text("1.1.1.1\n", encoding="utf-8")
    assert replay.main(["--ips", str(ips), "--dry-run"]) == 0
    assert capsys.readouterr().out.count("event.honeypot_ssh.") == replay.FAILED_LOGINS_PER_IP + 1


def test_refresh_picks_public_ipv4_and_adds_controls() -> None:
    source = ["# blocklist", "45.0.0.1", "45.0.0.2", "10.0.0.1", "::1", "junk", "8.8.8.8"]
    ips = refresh_replay_ips.pick(source, 2, seed=1)
    assert sorted(ips) == ["45.0.0.1", "45.0.0.2"]
    text = refresh_replay_ips.render(ips, T0)
    assert replay.load_ips(text.splitlines()) == [*ips, *refresh_replay_ips.CONTROLS]


def test_refresh_fails_when_source_too_small() -> None:
    with pytest.raises(ValueError):
        refresh_replay_ips.pick(["45.0.0.1"], 5)
