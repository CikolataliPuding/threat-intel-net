"""AbuseIPDB v2 adapter (PROJECT_SPEC Section 13.2): the primary reputation source.

GET https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90, header `Key`.
Only the IP is sent (Section 20.4). Response fields are validated before they are trusted (T-04).
"""

from __future__ import annotations

from typing import Any, ClassVar

import httpx
from threatnet_shared.enums import ProviderStatus
from threatnet_shared.schemas import ProviderResult

from .base import ConfigError, ExternalThreatIntelAdapter, Tier
from .http import invalid, raise_for_status, send


class AbuseIPDBAdapter(ExternalThreatIntelAdapter):
    name: ClassVar[str] = "abuseipdb"
    tier: ClassVar[Tier] = Tier.PRIMARY
    url: ClassVar[str] = "https://api.abuseipdb.com/api/v2/check"
    max_age_days: ClassVar[int] = 90  # report window, part of the request in Section 13.2
    default_cache_ttl_seconds: ClassVar[int] = 21600
    default_rate_limits: ClassVar[dict[str, int]] = {"per_day": 1000}

    def __init__(self, api_key: str, client: httpx.AsyncClient, cache_ttl_seconds: int) -> None:
        if not api_key:
            raise ConfigError("ABUSEIPDB_API_KEY is empty but abuseipdb is in ENABLED_PROVIDERS")
        self._api_key = api_key
        self._client = client
        self.cache_ttl_seconds = cache_ttl_seconds

    async def _query(self, ip: str) -> ProviderResult:
        response = await send(
            self._client.get(
                self.url,
                params={"ipAddress": ip, "maxAgeInDays": str(self.max_age_days)},
                headers={"Key": self._api_key, "Accept": "application/json"},
            )
        )
        raise_for_status(response)
        try:
            data = response.json()["data"]
        except (ValueError, KeyError, TypeError) as exc:
            raise invalid("body") from exc
        return self.result(ProviderStatus.OK, **_parse(data))

    def is_negative(self, result: ProviderResult) -> bool:
        return result.data.get("total_reports") == 0


def _parse(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise invalid("data")
    score = data.get("abuseConfidenceScore")
    reports = data.get("totalReports")
    if type(score) is not int or not 0 <= score <= 100:
        raise invalid("abuseConfidenceScore")
    if type(reports) is not int or reports < 0:
        raise invalid("totalReports")
    return {
        "abuse_confidence": score,
        "total_reports": reports,
        "country": _optional_str(data.get("countryCode"), "countryCode", 2),
        "usage_type": _optional_str(data.get("usageType"), "usageType", 64),
        "isp": _optional_str(data.get("isp"), "isp", 128),
    }


def _optional_str(value: Any, field: str, max_len: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise invalid(field)
    return value[:max_len]
