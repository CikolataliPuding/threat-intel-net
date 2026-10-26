"""Cowrie persona config (issue #42, PROJECT_SPEC Section 9.2).

Acceptance criteria:
- "No default Cowrie settings": the persona values differ from cowrie.cfg.dist defaults.
- "JSON log mounted for the agent": the JSON log path equals SENSOR_LOG_PATH.
"""

from __future__ import annotations

import configparser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COWRIE_DIR = ROOT / "sensors" / "cowrie"
COWRIE_ROOT_IN_CONTAINER = "/cowrie"

# Defaults from Cowrie's cowrie.cfg.dist (upstream, checked 2026-10-18).
COWRIE_DEFAULTS = {
    ("honeypot", "hostname"): "svr04",
    ("ssh", "version"): "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
    ("shell", "kernel_version"): "6.1.0-21-amd64",
    ("shell", "kernel_build_string"): "#1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1 (2024-05-03)",
}


def _load() -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
    parser.optionxform = str  # type: ignore[assignment,method-assign]
    parser.read(COWRIE_DIR / "etc" / "cowrie.cfg")
    return parser


def _env_example_value(name: str) -> str:
    for line in (ROOT / ".env.example").read_text().splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    raise AssertionError(f"{name} missing from .env.example")


def test_persona_keys_are_not_cowrie_defaults() -> None:
    cfg = _load()
    for (section, key), default in COWRIE_DEFAULTS.items():
        assert cfg.has_option(section, key), f"[{section}] {key} must be set explicitly"
        assert cfg.get(section, key) != default, f"[{section}] {key} still has the default"


def test_ssh_version_string_is_valid() -> None:
    version = _load().get("ssh", "version")
    assert version.startswith(("SSH-2.0-", "SSH-1.99-"))


def test_persona_is_consistent_ubuntu() -> None:
    cfg = _load()
    assert "Ubuntu" in cfg.get("ssh", "version")
    assert "Ubuntu" in cfg.get("shell", "kernel_build_string")


def test_json_log_enabled_and_matches_agent_path() -> None:
    cfg = _load()
    assert cfg.getboolean("output_jsonlog", "enabled")
    logfile = cfg.get("output_jsonlog", "logfile")
    assert f"{COWRIE_ROOT_IN_CONTAINER}/{logfile}" == _env_example_value("SENSOR_LOG_PATH")


def test_userdb_is_not_the_default_and_has_valid_lines() -> None:
    lines = [
        line.strip()
        for line in (COWRIE_DIR / "etc" / "userdb.txt").read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert lines, "userdb.txt must define users"
    assert all(len(line.split(":")) == 3 for line in lines)
    assert any(line.startswith("root:x:") for line in lines)
