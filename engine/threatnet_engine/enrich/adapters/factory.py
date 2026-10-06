"""Adapter factory (PROJECT_SPEC Section 13.2): ENABLED_PROVIDERS -> adapters.

A new source registers one builder in `_BUILDERS`; nothing else changes (NFR-05, QS-05).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx

from .abuseipdb import AbuseIPDBAdapter
from .base import ConfigError, ExternalThreatIntelAdapter, ThreatIntelAdapter
from .geoip import GeoIPAdapter
from .mock import MockThreatIntelAdapter
from .virustotal import VirusTotalAdapter


@dataclass(frozen=True)
class AdapterSettings:
    env: Mapping[str, str]  # environment variables (Section 17.1)
    enrichment: Mapping[str, Any]  # policy.yaml > enrichment (Section 17.2)
    http_client: httpx.AsyncClient = field(repr=False)

    def cache_ttl(self, adapter: type[ExternalThreatIntelAdapter]) -> int:
        ttls = self.enrichment.get("cache_ttl_seconds", {})
        return int(ttls.get(adapter.name, adapter.default_cache_ttl_seconds))


def _abuseipdb(s: AdapterSettings) -> ThreatIntelAdapter:
    key = s.env.get("ABUSEIPDB_API_KEY", "")
    return AbuseIPDBAdapter(key, s.http_client, s.cache_ttl(AbuseIPDBAdapter))


def _virustotal(s: AdapterSettings) -> ThreatIntelAdapter:
    key = s.env.get("VT_API_KEY", "")
    return VirusTotalAdapter(key, s.http_client, s.cache_ttl(VirusTotalAdapter))


def _geoip(s: AdapterSettings) -> ThreatIntelAdapter:
    return GeoIPAdapter.from_file(s.env.get("GEOIP_DB_PATH", "/data/GeoLite2-ASN.mmdb"))


def _mock(s: AdapterSettings) -> ThreatIntelAdapter:
    path = s.env.get("MOCK_REPUTATION_FILE", "/etc/threatnet/mock_reputation.json")
    return MockThreatIntelAdapter.from_file(path)


_BUILDERS: dict[str, Callable[[AdapterSettings], ThreatIntelAdapter]] = {
    "geoip": _geoip,
    "mock": _mock,
    "abuseipdb": _abuseipdb,
    "virustotal": _virustotal,
}


def parse_enabled(value: str) -> list[str]:
    """`"geoip, abuseipdb,,mock"` -> `["geoip", "abuseipdb", "mock"]` (order kept, no duplicates)."""
    names: list[str] = []
    for part in value.split(","):
        name = part.strip().lower()
        if name and name not in names:
            names.append(name)
    return names


def build_adapters(enabled: list[str], settings: AdapterSettings) -> list[ThreatIntelAdapter]:
    """Builds adapters from the ENABLED_PROVIDERS list; fails fast on unknown names."""
    unknown = [name for name in enabled if name not in _BUILDERS]
    if unknown:
        raise ConfigError(f"unknown providers in ENABLED_PROVIDERS: {', '.join(unknown)}")
    return [_BUILDERS[name](settings) for name in enabled]
