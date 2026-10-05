"""Firewall adapters (PROJECT_SPEC Section 14, Adapter pattern).

`FIREWALL_ADAPTER=ipset`  -> IpsetFirewallAdapter: drives `ipset` inside the gateway container
                             through its command receiver on mgmt_net (ADR-019 mechanism (b),
                             protocol proposed in ADR-020).
`FIREWALL_ADAPTER=dryrun` -> DryRunFirewallAdapter: remembers entries in memory (tests, demo
                             without a gateway).

A new firewall = a new class implementing `FirewallAdapter` (Rule 3).
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable, Mapping
from typing import Protocol

import httpx


class FirewallError(Exception):
    """The firewall did not confirm the change; the agent retries (Section 14)."""


class FirewallAdapter(Protocol):
    async def block(self, ip: str, ttl_seconds: int) -> None:
        """`ipset add <set> <ip> timeout <ttl> -exist` — idempotent, refreshes the timeout."""

    async def unblock(self, ip: str) -> None:
        """`ipset del <set> <ip> -exist` — idempotent."""

    async def boot_id(self) -> str:
        """Changes whenever the firewall lost its entries (gateway restart, Section 21)."""


class DryRunFirewallAdapter:
    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._boot_id = str(uuid.uuid4())
        self.entries: dict[str, float] = {}  # ip -> expiry (epoch seconds)

    async def block(self, ip: str, ttl_seconds: int) -> None:
        self.entries[ip] = self._clock() + ttl_seconds

    async def unblock(self, ip: str) -> None:
        self.entries.pop(ip, None)

    async def boot_id(self) -> str:
        return self._boot_id

    def active(self) -> set[str]:
        now = self._clock()
        return {ip for ip, expiry in self.entries.items() if expiry > now}

    def restart(self) -> None:
        """Simulates a gateway restart: the set is empty and the boot id changes."""
        self.entries.clear()
        self._boot_id = str(uuid.uuid4())


class IpsetFirewallAdapter:
    """Client of the gateway command receiver (ADR-020, proposed).

    POST /block {"ip", "ttl_seconds"}   POST /unblock {"ip"}   GET /health -> {"boot_id", ...}
    Authenticated with `Authorization: Bearer <GATEWAY_TOKEN>`; the token is never logged.
    """

    def __init__(self, base_url: str, token: str, client: httpx.AsyncClient) -> None:
        if not token:
            raise ValueError(
                "GATEWAY_TOKEN is empty; the gateway must not accept anonymous commands"
            )
        self._base = base_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {token}"}
        self._client = client

    async def _call(
        self, method: str, path: str, body: dict[str, object] | None = None
    ) -> httpx.Response:
        try:
            response = await self._client.request(
                method, f"{self._base}{path}", json=body, headers=self._headers
            )
        except httpx.HTTPError as exc:
            raise FirewallError(f"{path}: {type(exc).__name__}") from exc
        if response.status_code != 200:
            raise FirewallError(f"{path}: http_{response.status_code}")
        return response

    async def block(self, ip: str, ttl_seconds: int) -> None:
        await self._call("POST", "/block", {"ip": ip, "ttl_seconds": ttl_seconds})

    async def unblock(self, ip: str) -> None:
        await self._call("POST", "/unblock", {"ip": ip})

    async def boot_id(self) -> str:
        response = await self._call("GET", "/health")
        try:
            data = response.json()
            if data.get("rules_loaded") is False:
                raise FirewallError("/health: rules not loaded yet")
            return str(data["boot_id"])
        except (ValueError, KeyError, AttributeError) as exc:
            raise FirewallError("/health: invalid response") from exc


def build_firewall(env: Mapping[str, str], client: httpx.AsyncClient) -> FirewallAdapter:
    kind = env.get("FIREWALL_ADAPTER", "ipset")
    if kind == "dryrun":
        return DryRunFirewallAdapter()
    if kind == "ipset":
        return IpsetFirewallAdapter(
            env.get("GATEWAY_URL", "http://gateway:9099"), env.get("GATEWAY_TOKEN", ""), client
        )
    raise ValueError(f"unknown FIREWALL_ADAPTER {kind!r}; use ipset or dryrun")
