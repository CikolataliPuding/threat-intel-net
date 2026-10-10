"""Adapter + Factory (PROJECT_SPEC Section 13.2).

NEW THREAT INTEL SOURCE = a new subclass of this class + registration in the factory.
No other file changes (NFR-05).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from threatnet_shared.schemas import ProviderResult


class ThreatIntelAdapter(ABC):
    name: str
    cache_ttl_seconds: int

    @abstractmethod
    async def lookup(self, ip: str) -> ProviderResult: ...


def build_adapters(enabled: list[str], settings: dict[str, Any]) -> list[ThreatIntelAdapter]:
    """Builds adapters from the ENABLED_PROVIDERS list."""
    raise NotImplementedError("TODO(spec: Section 13.2)")
