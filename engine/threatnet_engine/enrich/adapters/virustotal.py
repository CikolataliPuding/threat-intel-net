"""VirusTotal v3 adapter (PROJECT_SPEC Section 13.2): the second opinion.

GET https://www.virustotal.com/api/v3/ip_addresses/{ip}, header `x-apikey`.
Secondary tier: the Enricher calls it only when the AbuseIPDB verdict is ambiguous (ADR-006).

`malicious_ratio = (malicious + 0.5 × suspicious) / total engines` (Section 13.3) is computed
here so that every consumer uses the same definition.
"""

from __future__ import annotations

from typing import Any, ClassVar

import httpx
from threatnet_shared.enums import ProviderStatus
from threatnet_shared.schemas import ProviderResult

from .base import ConfigError, ExternalThreatIntelAdapter, Tier
from .http import invalid, raise_for_status, send

_STATS = ("malicious", "suspicious", "harmless", "undetected")


class VirusTotalAdapter(ExternalThreatIntelAdapter):
    name: ClassVar[str] = "virustotal"
    tier: ClassVar[Tier] = Tier.SECONDARY
    url: ClassVar[str] = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    default_cache_ttl_seconds: ClassVar[int] = 43200
    default_rate_limits: ClassVar[dict[str, int]] = {"per_minute": 4, "per_day": 500}

    def __init__(self, api_key: str, client: httpx.AsyncClient, cache_ttl_seconds: int) -> None:
        if not api_key:
            raise ConfigError("VT_API_KEY is empty but virustotal is in ENABLED_PROVIDERS")
        self._api_key = api_key
        self._client = client
        self.cache_ttl_seconds = cache_ttl_seconds

    async def _query(self, ip: str) -> ProviderResult:
        response = await send(
            self._client.get(self.url.format(ip=ip), headers={"x-apikey": self._api_key})
        )
        if response.status_code == 404:  # VirusTotal has never seen this IP
            return self.result(ProviderStatus.OK, **_summary({k: 0 for k in _STATS}))
        raise_for_status(response)
        try:
            stats = response.json()["data"]["attributes"]["last_analysis_stats"]
        except (ValueError, KeyError, TypeError) as exc:
            raise invalid("body") from exc
        return self.result(ProviderStatus.OK, **_summary(stats))

    def is_negative(self, result: ProviderResult) -> bool:
        return result.data.get("total_engines") == 0


def _summary(stats: Any) -> dict[str, Any]:
    if not isinstance(stats, dict):
        raise invalid("last_analysis_stats")
    for key, value in stats.items():
        if type(value) is not int or value < 0:
            raise invalid(f"last_analysis_stats.{key}")
    total = sum(stats.values())
    counts = {key: stats.get(key, 0) for key in _STATS}
    ratio = (counts["malicious"] + 0.5 * counts["suspicious"]) / total if total else 0.0
    return {**counts, "total_engines": total, "malicious_ratio": round(ratio, 4)}
