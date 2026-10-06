"""Command pattern for firewall changes (PROJECT_SPEC Sections 14, 24.1).

A `BlockCommand` message (Section 10.5) becomes a `FirewallCommand` with `execute()` and
`undo()`. Both are idempotent because the firewall commands are (`-exist`).
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from threatnet_shared.enums import ActionType
from threatnet_shared.schemas import BlockCommand

from .firewall import FirewallAdapter


class FirewallCommand(ABC):
    def __init__(self, firewall: FirewallAdapter, ip: str) -> None:
        self.firewall = firewall
        self.ip = ip

    @abstractmethod
    async def execute(self) -> None: ...

    @abstractmethod
    async def undo(self) -> None: ...


class BlockIp(FirewallCommand):
    def __init__(self, firewall: FirewallAdapter, ip: str, ttl_seconds: int) -> None:
        super().__init__(firewall, ip)
        self.ttl_seconds = ttl_seconds

    async def execute(self) -> None:
        await self.firewall.block(self.ip, self.ttl_seconds)

    async def undo(self) -> None:
        await self.firewall.unblock(self.ip)


class UnblockIp(FirewallCommand):
    def __init__(self, firewall: FirewallAdapter, ip: str, restore_ttl_seconds: int | None) -> None:
        super().__init__(firewall, ip)
        self.restore_ttl_seconds = restore_ttl_seconds

    async def execute(self) -> None:
        await self.firewall.unblock(self.ip)

    async def undo(self) -> None:
        if self.restore_ttl_seconds:
            await self.firewall.block(self.ip, self.restore_ttl_seconds)


def from_message(message: BlockCommand, firewall: FirewallAdapter) -> FirewallCommand:
    if message.action == ActionType.BLOCK:
        if not message.ttl_seconds or message.ttl_seconds <= 0:
            raise ValueError(
                "BLOCK without a positive ttl_seconds (FR-11: blocks are time-limited)"
            )
        return BlockIp(firewall, message.ip, message.ttl_seconds)
    return UnblockIp(firewall, message.ip, None)
