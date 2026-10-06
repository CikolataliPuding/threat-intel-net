"""Second whitelist check before every block (PROJECT_SPEC Section 14, T-11, FR-10).

Defence in depth: the engine already decides MONITOR for whitelisted IPs (Section 13.4 rule 1).
If a BLOCK for a whitelisted IP still reaches the agent, the engine has a bug; the agent refuses.

Static part: `policy.yaml > whitelist_static`, re-read when the file changes (hot reload,
Section 17.3). Dynamic part: the `whitelist` table, asked on every command (never cached, so a
whitelist entry added a second ago is honoured).
"""

from __future__ import annotations

import ipaddress
import logging
import os
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path

import yaml

log = logging.getLogger(__name__)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_networks(entries: Iterable[str]) -> list[Network]:
    return [ipaddress.ip_network(str(e), strict=False) for e in entries]


class StaticWhitelist:
    def __init__(self, networks: list[Network]) -> None:
        self._networks = networks

    def contains(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr.version == net.version and addr in net for net in self._networks)


class PolicyFileWhitelist(StaticWhitelist):
    """Static whitelist from POLICY_FILE; keeps the last valid list if the file becomes invalid."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._mtime: float | None = None
        super().__init__([])
        self.refresh()

    def refresh(self) -> None:
        try:
            mtime = os.stat(self._path).st_mtime
            if mtime == self._mtime:
                return
            policy = yaml.safe_load(self._path.read_text(encoding="utf-8")) or {}
            self._networks = parse_networks(policy.get("whitelist_static", []))
            self._mtime = mtime
        except (OSError, yaml.YAMLError, ValueError, AttributeError) as exc:
            if self._mtime is None:
                raise  # no valid list at all: refuse to start rather than block blindly
            log.error(
                "policy file invalid, keeping previous static whitelist",
                extra={"extra_fields": {"error": type(exc).__name__}},
            )

    def contains(self, ip: str) -> bool:
        self.refresh()
        return super().contains(ip)


class Whitelist:
    def __init__(self, static: StaticWhitelist, dynamic: Callable[[str], Awaitable[bool]]) -> None:
        self._static = static
        self._dynamic = dynamic

    async def contains(self, ip: str) -> bool:
        return self._static.contains(ip) or await self._dynamic(ip)
