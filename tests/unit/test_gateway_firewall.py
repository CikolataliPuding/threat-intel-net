"""IpsetFirewallAdapter: the gateway command receiver protocol (ADR-020, proposed)."""

from __future__ import annotations

import httpx
import pytest
import respx
from threatnet_action.firewall import (
    DryRunFirewallAdapter,
    FirewallError,
    IpsetFirewallAdapter,
    build_firewall,
)

URL = "http://gateway:9099"
TOKEN = "gw-test-token"


@pytest.fixture
async def adapter() -> IpsetFirewallAdapter:
    async with httpx.AsyncClient() as client:
        yield IpsetFirewallAdapter(URL, TOKEN, client)


@respx.mock
async def test_block_and_unblock_requests(adapter: IpsetFirewallAdapter) -> None:
    blk = respx.post(f"{URL}/block").mock(return_value=httpx.Response(200, json={"rc": 0}))
    unb = respx.post(f"{URL}/unblock").mock(return_value=httpx.Response(200, json={"rc": 0}))
    await adapter.block("172.30.0.15", 3600)
    await adapter.unblock("172.30.0.15")
    assert blk.calls.last.request.read() == b'{"ip":"172.30.0.15","ttl_seconds":3600}'
    assert blk.calls.last.request.headers["Authorization"] == f"Bearer {TOKEN}"
    assert unb.calls.last.request.read() == b'{"ip":"172.30.0.15"}'


@respx.mock
async def test_errors_raise_firewall_error_without_token(adapter: IpsetFirewallAdapter) -> None:
    respx.post(f"{URL}/block").mock(return_value=httpx.Response(500, json={"rc": 1}))
    with pytest.raises(FirewallError) as err:
        await adapter.block("172.30.0.15", 60)
    assert TOKEN not in str(err.value)
    respx.post(f"{URL}/unblock").mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(FirewallError):
        await adapter.unblock("172.30.0.15")


@respx.mock
async def test_boot_id(adapter: IpsetFirewallAdapter) -> None:
    respx.get(f"{URL}/health").mock(
        side_effect=[
            httpx.Response(200, json={"boot_id": "b1", "rules_loaded": True}),
            httpx.Response(200, json={"boot_id": "b2", "rules_loaded": False}),
            httpx.Response(200, text="nope"),
        ]
    )
    assert await adapter.boot_id() == "b1"
    with pytest.raises(FirewallError, match="not loaded"):
        await adapter.boot_id()
    with pytest.raises(FirewallError, match="invalid"):
        await adapter.boot_id()


async def test_build_firewall() -> None:
    async with httpx.AsyncClient() as client:
        assert isinstance(
            build_firewall({"FIREWALL_ADAPTER": "dryrun"}, client), DryRunFirewallAdapter
        )
        assert isinstance(
            build_firewall({"FIREWALL_ADAPTER": "ipset", "GATEWAY_TOKEN": "t"}, client),
            IpsetFirewallAdapter,
        )
        with pytest.raises(ValueError, match="GATEWAY_TOKEN"):
            build_firewall({"FIREWALL_ADAPTER": "ipset"}, client)
        with pytest.raises(ValueError):
            build_firewall({"FIREWALL_ADAPTER": "nftables"}, client)
