"""Cowrie persona config (issues #42 and #114, PROJECT_SPEC Section 9.2).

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


# --- Issue #114: honeyfs and the internal persona -------------------------------------------

PERSONAS = {
    "dmz": COWRIE_DIR,
    "internal": COWRIE_DIR / "internal",
}
LOGIN_SHELLS = ("/bin/bash", "/bin/sh")
STOCK_COWRIE_USER = "phil"


def _persona_cfg(base: Path) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
    parser.optionxform = str  # type: ignore[assignment,method-assign]
    parser.read(base / "etc" / "cowrie.cfg")
    return parser


def _os_release(base: Path) -> dict[str, str]:
    values = {}
    for line in (base / "honeyfs" / "etc" / "os-release").read_text().splitlines():
        key, _, value = line.partition("=")
        values[key] = value.strip('"')
    return values


def _passwd(base: Path) -> dict[str, str]:
    """Return user -> login shell from the persona's honeyfs /etc/passwd."""
    users = {}
    for line in (base / "honeyfs" / "etc" / "passwd").read_text().splitlines():
        fields = line.split(":")
        assert len(fields) == 7, f"malformed passwd line: {line}"
        users[fields[0]] = fields[6]
    return users


def _accepting_users(base: Path) -> set[str]:
    accepted = set()
    for line in (base / "etc" / "userdb.txt").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            user, _, password = line.split(":")
            if not password.startswith("!"):
                accepted.add(user)
    return accepted


def test_dmz_os_release_is_ubuntu_2204() -> None:
    values = _os_release(PERSONAS["dmz"])
    assert values["ID"] == "ubuntu"
    assert values["VERSION_ID"] == "22.04"
    assert "Debian" not in values["PRETTY_NAME"]


def test_internal_os_release_is_ubuntu_2004() -> None:
    values = _os_release(PERSONAS["internal"])
    assert values["ID"] == "ubuntu"
    assert values["VERSION_ID"] == "20.04"


def test_no_persona_ships_the_stock_cowrie_user() -> None:
    for name, base in PERSONAS.items():
        assert STOCK_COWRIE_USER not in _passwd(base), name


def test_hostname_files_match_the_configured_hostname() -> None:
    for name, base in PERSONAS.items():
        hostname = _persona_cfg(base).get("honeypot", "hostname")
        etc = base / "honeyfs" / "etc"
        assert (etc / "hostname").read_text().strip() == hostname, name
        assert f"127.0.1.1 {hostname}" in (etc / "hosts").read_text(), name


def test_issue_banner_matches_os_release() -> None:
    for name, base in PERSONAS.items():
        pretty = _os_release(base)["PRETTY_NAME"]
        assert (base / "honeyfs" / "etc" / "issue").read_text().startswith(pretty), name


def test_www_data_cannot_log_in() -> None:
    for name, base in PERSONAS.items():
        assert "www-data" not in _accepting_users(base), name


def test_only_users_with_a_login_shell_accept_a_password() -> None:
    for name, base in PERSONAS.items():
        passwd = _passwd(base)
        for user in _accepting_users(base):
            assert user in passwd, f"{name}: {user} accepts logins but is not in /etc/passwd"
            assert passwd[user] in LOGIN_SHELLS, f"{name}: {user} has a nologin shell"


def test_root_rule_is_documented_as_a_deliberate_trade_off() -> None:
    readme = (COWRIE_DIR / "README.md").read_text()
    assert "trade-off" in readme
    assert "root" in readme


def test_internal_persona_keys_are_not_cowrie_defaults() -> None:
    cfg = _persona_cfg(PERSONAS["internal"])
    for (section, key), default in COWRIE_DEFAULTS.items():
        assert cfg.has_option(section, key), f"[{section}] {key} must be set explicitly"
        assert cfg.get(section, key) != default, f"[{section}] {key} still has the default"


def test_internal_persona_is_consistent_ubuntu_2004() -> None:
    cfg = _persona_cfg(PERSONAS["internal"])
    assert "Ubuntu" in cfg.get("ssh", "version")
    assert "Ubuntu" in cfg.get("shell", "kernel_build_string")
    assert cfg.get("shell", "kernel_version").startswith("5.4.")
    assert "OpenSSH_8.2" in cfg.get("ssh", "version")


def test_internal_persona_differs_from_the_dmz_persona() -> None:
    dmz, internal = _persona_cfg(PERSONAS["dmz"]), _persona_cfg(PERSONAS["internal"])
    for section, key in [
        ("honeypot", "hostname"),
        ("ssh", "version"),
        ("shell", "kernel_version"),
        ("shell", "kernel_build_string"),
    ]:
        assert dmz.get(section, key) != internal.get(section, key), f"[{section}] {key}"
    assert (
        _os_release(PERSONAS["dmz"])["VERSION_ID"]
        != _os_release(PERSONAS["internal"])["VERSION_ID"]
    )


def test_both_personas_log_to_the_agent_path_and_fix_the_honeyfs_mount() -> None:
    for name, base in PERSONAS.items():
        cfg = _persona_cfg(base)
        logfile = cfg.get("output_jsonlog", "logfile")
        assert f"{COWRIE_ROOT_IN_CONTAINER}/{logfile}" == _env_example_value(
            "SENSOR_LOG_PATH"
        ), name
        assert cfg.get("honeypot", "contents_path") == f"{COWRIE_ROOT_IN_CONTAINER}/honeyfs", name


def test_internal_userdb_is_its_own_file() -> None:
    assert (PERSONAS["internal"] / "etc" / "userdb.txt").read_text() != (
        COWRIE_DIR / "etc" / "userdb.txt"
    ).read_text()
