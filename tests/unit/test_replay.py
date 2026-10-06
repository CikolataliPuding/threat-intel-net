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
    monkeypatch.setattr(replay, "ATTACK_SIM_DIR", tmp_path)
    (tmp_path / "ips.txt").write_text("1.1.1.1", encoding="utf-8")
    assert replay.main(["--ips", "ips.txt"]) == 2


def test_dry_run_prints_events(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(replay, "ATTACK_SIM_DIR", tmp_path)
    (tmp_path / "ips.txt").write_text("1.1.1.1", encoding="utf-8")
    assert replay.main(["--ips", "ips.txt", "--dry-run"]) == 0
    assert capsys.readouterr().out.count("event.honeypot_ssh.") == replay.FAILED_LOGINS_PER_IP + 1


@pytest.mark.parametrize(
    "name",
    ["", ".", "..", "../policy/policy.yaml", "sub/ips.txt", "C:/Windows/win.ini", "/etc/passwd"],
)
def test_list_paths_outside_attack_sim_refused(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="file name inside"):
        replay.list_file(name, tmp_path)
    with pytest.raises(ValueError, match="file name inside"):
        refresh_replay_ips.attack_sim_file(name, tmp_path)


def test_dry_run_rejects_path_argument(capsys: pytest.CaptureFixture[str]) -> None:
    assert replay.main(["--ips", "../policy/policy.yaml", "--dry-run"]) == 2
    assert "file name inside" in capsys.readouterr().err


def test_repository_controls_are_public() -> None:
    controls = refresh_replay_ips.load_controls()
    assert controls == ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
    assert replay.load_ips(controls) == controls


def test_refresh_picks_public_ipv4_and_adds_controls() -> None:
    source = ["# blocklist", "45.0.0.1", "45.0.0.2", "10.0.0.1", "::1", "junk", "8.8.8.8"]
    controls = ["8.8.8.8"]
    ips = refresh_replay_ips.pick(source, 2, exclude=controls)
    assert sorted(ips) == ["45.0.0.1", "45.0.0.2"]
    text = refresh_replay_ips.render(ips, controls, T0)
    assert replay.load_ips(text.splitlines()) == [*ips, *controls]


def test_refresh_fails_when_source_too_small() -> None:
    with pytest.raises(ValueError):
        refresh_replay_ips.pick(["45.0.0.1"], 5)


def test_refresh_selection_is_stable_per_day() -> None:
    source = [f"45.0.0.{i}" for i in range(1, 51)]
    first = refresh_replay_ips.pick(source, 5, salt="2026-12-01")
    assert first == refresh_replay_ips.pick(list(reversed(source)), 5, salt="2026-12-01")
    assert len(set(first)) == 5
    assert first != refresh_replay_ips.pick(source, 5, salt="2026-12-02")
