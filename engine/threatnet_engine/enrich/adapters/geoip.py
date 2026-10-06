"""GeoIP from a local MaxMind database (PROJECT_SPEC Section 13.2).

Free and local, so it runs in the local tier without cache or rate limit. It adds context
(country, ASN) but no reputation, so it does not count towards completeness.

The database file is not in the repository (MaxMind licence, `*.mmdb` is gitignored). If it is
missing the adapter answers `error` instead of stopping the engine: GeoIP is never essential.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, ClassVar, Protocol

from threatnet_shared.enums import ProviderStatus
from threatnet_shared.schemas import ProviderResult

from .base import ThreatIntelAdapter, Tier, is_public

log = logging.getLogger(__name__)


class GeoReader(Protocol):
    def get(self, ip_address: str) -> Any: ...


class GeoIPAdapter(ThreatIntelAdapter):
    name: ClassVar[str] = "geoip"
    tier: ClassVar[Tier] = Tier.LOCAL
    provides_reputation: ClassVar[bool] = False

    def __init__(self, reader: GeoReader | None) -> None:
        self._reader = reader

    @classmethod
    def from_file(cls, path: str | Path) -> GeoIPAdapter:
        if not Path(path).is_file():
            log.warning(
                "GeoIP database missing, geoip answers error",
                extra={"extra_fields": {"provider": cls.name, "path": str(path)}},
            )
            return cls(None)
        import maxminddb

        return cls(maxminddb.open_database(str(path)))

    async def lookup(self, ip: str) -> ProviderResult:
        if not is_public(ip):
            return self.result(ProviderStatus.NOT_APPLICABLE, reason="private_ip")
        if self._reader is None:
            return self.result(ProviderStatus.ERROR, reason="database_missing")
        try:
            record = self._reader.get(ip) or {}
        except ValueError:
            return self.result(ProviderStatus.ERROR, reason="invalid_ip")
        country = (record.get("country") or record.get("registered_country") or {}).get("iso_code")
        return self.result(
            ProviderStatus.OK,
            country=country,
            asn=record.get("autonomous_system_number"),
            as_org=record.get("autonomous_system_organization"),
        )
