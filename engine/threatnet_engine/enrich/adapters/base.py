"""Adapter + Factory (PROJECT_SPEC Bölüm 13.2).

YENİ İSTİHBARAT KAYNAĞI = bu sınıftan yeni bir alt sınıf + factory'ye kayıt.
Başka hiçbir dosya değişmez (NFR-05).
"""
from __future__ import annotations

from abc import ABC, abstractmethod

from threatnet_shared.schemas import ProviderResult


class ThreatIntelAdapter(ABC):
    name: str
    cache_ttl_seconds: int

    @abstractmethod
    async def lookup(self, ip: str) -> ProviderResult: ...


def build_adapters(enabled: list[str], settings: dict) -> list[ThreatIntelAdapter]:
    """ENABLED_PROVIDERS listesine göre adaptörleri kurar."""
    raise NotImplementedError("TODO(spec: Bölüm 13.2)")
