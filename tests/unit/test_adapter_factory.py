"""Adapter factory, mock and GeoIP adapters (Section 13.2, NFR-05)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from threatnet_engine.enrich.adapters.abuseipdb import AbuseIPDBAdapter
from threatnet_engine.enrich.adapters.base import ConfigError
from threatnet_engine.enrich.adapters.factory import AdapterSettings, build_adapters, parse_enabled
from threatnet_engine.enrich.adapters.geoip import GeoIPAdapter
from threatnet_engine.enrich.adapters.mock import MockThreatIntelAdapter
from threatnet_engine.enrich.adapters.virustotal import VirusTotalAdapter
from threatnet_shared.enums import ProviderStatus

REPO = Path(__file__).resolve().parents[2]
ENRICHMENT = {"cache_ttl_seconds": {"abuseipdb": 100, "negative": 10}}


@pytest.fixture
async def client() -> httpx.AsyncClient:
    async with httpx.AsyncClient() as c:
        yield c


def settings(client: httpx.AsyncClient, **env: str) -> AdapterSettings:
    base = {"MOCK_REPUTATION_FILE": str(REPO / "policy" / "mock_reputation.json")}
    return AdapterSettings(env={**base, **env}, enrichment=ENRICHMENT, http_client=client)


def test_parse_enabled() -> None:
    assert parse_enabled(" geoip, AbuseIPDB,,mock,geoip ") == ["geoip", "abuseipdb", "mock"]
    assert parse_enabled("") == []


async def test_builds_in_order_with_policy_ttls(client: httpx.AsyncClient, tmp_path: Path) -> None:
    adapters = build_adapters(
        ["mock", "geoip", "abuseipdb", "virustotal"],
        settings(
            client,
            ABUSEIPDB_API_KEY="k1",
            VT_API_KEY="k2",
            GEOIP_DB_PATH=str(tmp_path / "missing.mmdb"),
        ),
    )
    assert [type(a) for a in adapters] == [
        MockThreatIntelAdapter,
        GeoIPAdapter,
        AbuseIPDBAdapter,
        VirusTotalAdapter,
    ]
    assert adapters[2].cache_ttl_seconds == 100  # from policy
    assert adapters[3].cache_ttl_seconds == VirusTotalAdapter.default_cache_ttl_seconds


async def test_unknown_provider_rejected(client: httpx.AsyncClient) -> None:
    with pytest.raises(ConfigError, match="shodan"):
        build_adapters(["mock", "shodan"], settings(client))


async def test_missing_key_rejected_at_startup(client: httpx.AsyncClient) -> None:
    with pytest.raises(ConfigError, match="ABUSEIPDB_API_KEY"):
        build_adapters(["abuseipdb"], settings(client))


async def test_repository_mock_file_loads() -> None:
    adapter = MockThreatIntelAdapter.from_file(REPO / "policy" / "mock_reputation.json")
    result = await adapter.lookup("172.30.0.15")
    assert result.status == ProviderStatus.OK
    assert result.data["abuse_confidence"] == 92


async def test_mock_unknown_lab_ip_has_zero_reputation() -> None:
    result = await MockThreatIntelAdapter({}).lookup("172.30.0.99")
    assert result.data == {"abuse_confidence": 0, "total_reports": 0, "country": None}


async def test_mock_leaves_public_ips_to_real_adapters() -> None:
    result = await MockThreatIntelAdapter({}).lookup("8.8.8.8")
    assert result.status == ProviderStatus.NOT_APPLICABLE


@pytest.mark.parametrize(
    "record", [{"abuse_confidence": 101}, {"abuse_confidence": "92"}, {"total_reports": 1}]
)
def test_mock_validates_file(record: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        MockThreatIntelAdapter({"172.30.0.1": record})


def test_mock_unreadable_file(tmp_path: Path) -> None:
    bad = tmp_path / "m.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ConfigError):
        MockThreatIntelAdapter.from_file(bad)
    good = tmp_path / "ok.json"
    good.write_text(json.dumps({"_comment": "x"}), encoding="utf-8")
    assert MockThreatIntelAdapter.from_file(good)


class FakeReader:
    def get(self, ip_address: str) -> Any:
        return {
            "autonomous_system_number": 64500,
            "autonomous_system_organization": "Example AS",
            "country": {"iso_code": "XX"},
        }


async def test_geoip_lookup() -> None:
    result = await GeoIPAdapter(FakeReader()).lookup("8.8.8.8")
    assert result.status == ProviderStatus.OK
    assert result.data == {"country": "XX", "asn": 64500, "as_org": "Example AS"}
    assert not GeoIPAdapter.provides_reputation


async def test_geoip_private_and_missing_db() -> None:
    assert (await GeoIPAdapter(FakeReader()).lookup("10.0.0.1")).status == "not_applicable"
    missing = GeoIPAdapter.from_file("/nonexistent/GeoLite2-ASN.mmdb")
    assert (await missing.lookup("8.8.8.8")).data == {"reason": "database_missing"}
