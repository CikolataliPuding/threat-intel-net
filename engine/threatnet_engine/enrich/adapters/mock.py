"""Mock reputation for private lab IPs (PROJECT_SPEC Section 13.2, "Lab reality").

Attacker containers use private addresses that external services know nothing about, and that
must never be sent to them. This adapter stands in for AbuseIPDB for those addresses, using
`policy/mock_reputation.json` (mounted at MOCK_REPUTATION_FILE). Public IPs are left to the
real adapters (replay mode, FR-18).

An address that is not in the file gets `abuse_confidence = 0`, as the real AbuseIPDB answers
for an IP without reports.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, ClassVar

from threatnet_shared.enums import ProviderStatus
from threatnet_shared.schemas import ProviderResult

from .base import ConfigError, ThreatIntelAdapter, Tier, is_public


class MockThreatIntelAdapter(ThreatIntelAdapter):
    name: ClassVar[str] = "mock"
    tier: ClassVar[Tier] = Tier.LOCAL

    def __init__(self, reputations: Mapping[str, Mapping[str, Any]]) -> None:
        self._reputations = {ip: _validated(ip, rec) for ip, rec in reputations.items()}

    @classmethod
    def from_file(cls, path: str | Path) -> MockThreatIntelAdapter:
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(f"cannot read MOCK_REPUTATION_FILE {path}: {exc}") from exc
        return cls({ip: rec for ip, rec in raw.items() if not ip.startswith("_")})

    async def lookup(self, ip: str) -> ProviderResult:
        if is_public(ip):
            return self.result(ProviderStatus.NOT_APPLICABLE, reason="public_ip")
        rec = self._reputations.get(ip)
        if rec is None:
            return self.result(ProviderStatus.OK, abuse_confidence=0, total_reports=0, country=None)
        return self.result(ProviderStatus.OK, **rec)

    def is_negative(self, result: ProviderResult) -> bool:
        return bool(result.data.get("total_reports", 0) == 0)


def _validated(ip: str, rec: Mapping[str, Any]) -> dict[str, Any]:
    confidence = rec.get("abuse_confidence")
    reports = rec.get("total_reports", 0)
    if not isinstance(confidence, int) or not 0 <= confidence <= 100:
        raise ConfigError(f"mock reputation for {ip}: abuse_confidence must be an int 0-100")
    if not isinstance(reports, int) or reports < 0:
        raise ConfigError(f"mock reputation for {ip}: total_reports must be a non-negative int")
    return {"abuse_confidence": confidence, "total_reports": reports, "country": rec.get("country")}
