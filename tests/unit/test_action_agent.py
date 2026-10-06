"""Action agent: whitelist re-check, retries, idempotency, expiry, reconciliation (Section 14)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from threatnet_action.agent import DUPLICATE, RETRY_DELAYS_S, ActionAgent
from threatnet_action.commands import BlockIp, UnblockIp, from_message
from threatnet_action.firewall import DryRunFirewallAdapter, FirewallError
from threatnet_action.store import ActionRecord, ActiveBlock, AlertSpec, audit_action
from threatnet_action.whitelist import (
    PolicyFileWhitelist,
    StaticWhitelist,
    Whitelist,
    parse_networks,
)
from threatnet_shared.enums import ActionType, IndicatorState
from threatnet_shared.schemas import BlockCommand

T0 = datetime(2026, 10, 5, 3, 0, tzinfo=UTC)


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now

    def epoch(self) -> float:
        return self.now.timestamp()


class FakeStore:
    def __init__(self) -> None:
        self.records: dict[UUID, ActionRecord] = {}
        self.indicators: dict[str, IndicatorState] = {}
        self.dynamic_whitelist: set[str] = set()
        self.reapplied: list[tuple[list[ActiveBlock], str, AlertSpec | None]] = []

    async def seen(self, command_id: UUID) -> bool:
        return command_id in self.records

    async def record(self, rec: ActionRecord) -> bool:
        if rec.command.command_id in self.records:
            return False
        self.records[rec.command.command_id] = rec
        if rec.indicator_state is not None:
            self.indicators[rec.command.ip] = rec.indicator_state
        return True

    async def is_whitelisted(self, ip: str) -> bool:
        return ip in self.dynamic_whitelist

    async def active_blocks(self, now: datetime) -> list[ActiveBlock]:
        latest: dict[str, ActiveBlock] = {}
        for rec in self.records.values():
            if rec.command.action == ActionType.BLOCK and rec.status == "executed":
                assert rec.expires_at is not None
                if rec.expires_at > now:
                    latest[rec.command.ip] = ActiveBlock(rec.command.ip, rec.expires_at)
        return list(latest.values())

    async def expire_due(self, now: datetime) -> list[str]:
        active = {b.ip for b in await self.active_blocks(now)}
        due = [
            ip
            for ip, s in self.indicators.items()
            if s == IndicatorState.BLOCKED and ip not in active
        ]
        for ip in due:
            self.indicators[ip] = IndicatorState.EXPIRED
        return due

    async def record_reapply(
        self, blocks: list[ActiveBlock], boot_id: str, now: datetime, alert: AlertSpec | None
    ) -> None:
        self.reapplied.append((blocks, boot_id, alert))


class Publisher:
    def __init__(self) -> None:
        self.alerts: list[AlertSpec] = []

    async def publish(self, alert: AlertSpec) -> None:
        self.alerts.append(alert)


class FlakyFirewall(DryRunFirewallAdapter):
    def __init__(self, clock: Clock, failures: int) -> None:
        super().__init__(clock.epoch)
        self.failures = failures
        self.calls = 0

    async def block(self, ip: str, ttl_seconds: int) -> None:
        self.calls += 1
        if self.calls <= self.failures:
            raise FirewallError("/block: http_500")
        await super().block(ip, ttl_seconds)


class Harness:
    def __init__(self, firewall: DryRunFirewallAdapter | None = None) -> None:
        self.clock = Clock()
        self.firewall = firewall or DryRunFirewallAdapter(self.clock.epoch)
        self.store = FakeStore()
        self.publisher = Publisher()
        self.sleeps: list[float] = []
        static = StaticWhitelist(parse_networks(["172.20.0.0/16", "10.99.0.5/32"]))
        self.agent = ActionAgent(
            self.firewall,
            self.store,
            Whitelist(static, self.store.is_whitelisted),
            self.publisher,
            now=self.clock,
            sleep=self._sleep,
        )

    async def _sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.clock.now += timedelta(seconds=seconds)


def block(ip: str = "172.30.0.15", ttl: int | None = 3600, actor: str = "system") -> BlockCommand:
    return BlockCommand(
        action=ActionType.BLOCK, ip=ip, ttl_seconds=ttl, decision_id=uuid4(), actor=actor
    )


def unblock(ip: str = "172.30.0.15") -> BlockCommand:
    return BlockCommand(action=ActionType.UNBLOCK, ip=ip, actor="analyst:ayse")


async def test_block_executes_with_ttl() -> None:
    h = Harness()
    cmd = block()
    assert await h.agent.handle(cmd) == "executed"
    assert h.firewall.active() == {"172.30.0.15"}
    rec = h.store.records[cmd.command_id]
    assert rec.attempts == 1
    assert rec.expires_at == T0 + timedelta(seconds=3600)
    assert h.store.indicators["172.30.0.15"] == IndicatorState.BLOCKED
    assert h.publisher.alerts == []


@pytest.mark.parametrize("ip", ["172.20.5.5", "10.99.0.5"])
async def test_whitelisted_ip_skipped(ip: str) -> None:
    """T-11 / QS-03: a whitelisted IP never reaches the firewall, even if the engine says so."""
    h = Harness()
    cmd = block(ip)
    assert await h.agent.handle(cmd) == "skipped_whitelisted"
    assert h.firewall.entries == {}
    assert ip not in h.store.indicators
    assert [a.type for a in h.publisher.alerts] == ["whitelisted_block_attempt"]


async def test_dynamic_whitelist_checked() -> None:
    h = Harness()
    h.store.dynamic_whitelist.add("172.30.0.15")
    assert await h.agent.handle(block()) == "skipped_whitelisted"
    assert h.firewall.entries == {}


async def test_retries_then_success() -> None:
    h = Harness()
    h.firewall = FlakyFirewall(h.clock, failures=2)
    h.agent._firewall = h.firewall
    assert await h.agent.handle(block()) == "executed"
    assert h.sleeps == [1, 2]
    assert h.store.records[next(iter(h.store.records))].attempts == 3


async def test_retries_1_2_4_then_block_failed() -> None:
    h = Harness()
    h.firewall = FlakyFirewall(h.clock, failures=99)
    h.agent._firewall = h.firewall
    cmd = block()
    assert await h.agent.handle(cmd) == "failed"
    assert h.sleeps == list(RETRY_DELAYS_S) == [1, 2, 4]
    assert h.firewall.calls == 4
    rec = h.store.records[cmd.command_id]
    assert rec.attempts == 4
    assert rec.error == "/block: http_500"
    assert h.store.indicators["172.30.0.15"] == IndicatorState.BLOCK_FAILED
    assert [(a.severity, a.type) for a in h.publisher.alerts] == [("high", "BLOCK_FAILED")]


async def test_duplicate_delivery_is_ignored() -> None:
    h = Harness()
    cmd = block()
    await h.agent.handle(cmd)
    h.firewall.entries.clear()
    assert await h.agent.handle(cmd) == DUPLICATE
    assert h.firewall.entries == {}, "a redelivered command must not touch the firewall again"


async def test_block_without_ttl_is_refused() -> None:
    h = Harness()
    assert await h.agent.handle(block(ttl=None)) == "failed"
    assert h.firewall.entries == {}


async def test_malformed_ip_is_poison() -> None:
    with pytest.raises(ValueError):
        await Harness().agent.handle(block(ip="not-an-ip"))


async def test_unblock_moves_indicator_to_monitoring() -> None:
    h = Harness()
    await h.agent.handle(block())
    assert await h.agent.handle(unblock()) == "executed"
    assert h.firewall.active() == set()
    assert h.store.indicators["172.30.0.15"] == IndicatorState.MONITORING


async def test_expired_sweep() -> None:
    h = Harness()
    await h.agent.handle(block(ttl=60))
    assert await h.agent.sweep_expired() == []
    h.clock.now += timedelta(seconds=61)
    assert h.firewall.active() == set(), "the kernel (ipset timeout) ends the block"
    assert await h.agent.sweep_expired() == ["172.30.0.15"]
    assert h.store.indicators["172.30.0.15"] == IndicatorState.EXPIRED
    assert await h.agent.sweep_expired() == []


async def test_reconcile_reapplies_remaining_ttl_after_gateway_restart() -> None:
    h = Harness()
    assert await h.agent.reconcile() == 0  # startup, nothing to do
    await h.agent.handle(block("172.30.0.15", ttl=3600))
    await h.agent.handle(block("172.30.0.16", ttl=60))
    h.clock.now += timedelta(seconds=600)
    h.firewall.restart()
    assert h.firewall.active() == set()

    assert await h.agent.reconcile() == 1
    assert h.firewall.active() == {"172.30.0.15"}
    expiry = h.firewall.entries["172.30.0.15"]
    assert expiry == pytest.approx((T0 + timedelta(seconds=3600)).timestamp())
    blocks, _, alert = h.store.reapplied[-1]
    assert [b.ip for b in blocks] == ["172.30.0.15"]
    assert alert is not None and alert.type == "gateway_restarted"
    assert await h.agent.reconcile() == 0, "same boot id: nothing to do"


async def test_reconcile_waits_until_gateway_is_ready() -> None:
    class NotReady(DryRunFirewallAdapter):
        async def boot_id(self) -> str:
            raise FirewallError("/health: rules not loaded yet")

    h = Harness(NotReady())
    assert await h.agent.reconcile() == 0
    assert h.store.reapplied == []


async def test_command_objects_undo() -> None:
    fw = DryRunFirewallAdapter(lambda: 0.0)
    cmd = BlockIp(fw, "172.30.0.15", 60)
    await cmd.execute()
    assert "172.30.0.15" in fw.entries
    await cmd.undo()
    assert fw.entries == {}
    un = UnblockIp(fw, "172.30.0.15", restore_ttl_seconds=30)
    await un.undo()
    assert "172.30.0.15" in fw.entries
    assert isinstance(from_message(block(), fw), BlockIp)
    assert isinstance(from_message(unblock(), fw), UnblockIp)


def test_audit_action_names() -> None:
    rec = ActionRecord(block(), "skipped_whitelisted", attempts=0, created_at=T0)
    assert audit_action(rec) == "BLOCK_SKIPPED_WHITELISTED"
    assert audit_action(ActionRecord(unblock(), "executed", attempts=1, created_at=T0)) == "UNBLOCK"


def test_policy_file_whitelist_hot_reload(tmp_path: Path) -> None:
    policy = tmp_path / "policy.yaml"
    policy.write_text("whitelist_static:\n  - 172.20.0.0/16\n", encoding="utf-8")
    wl = PolicyFileWhitelist(policy)
    assert wl.contains("172.20.1.1")
    assert not wl.contains("::1")
    policy.write_text("whitelist_static:\n  - 10.0.0.0/8\n", encoding="utf-8")
    import os

    os.utime(policy, (1, 1))
    assert wl.contains("10.1.1.1")
    policy.write_text("whitelist_static: [not-a-cidr]\n", encoding="utf-8")
    os.utime(policy, (2, 2))
    assert wl.contains("10.1.1.1"), "invalid file keeps the previous list"


def test_policy_file_missing_refuses_start(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        PolicyFileWhitelist(tmp_path / "missing.yaml")
