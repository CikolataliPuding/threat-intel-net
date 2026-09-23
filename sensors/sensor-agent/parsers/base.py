"""Sensör parser'ları — normalizasyon SINIRDA yapılır (ADR-013).

Yeni sensör türü = yeni parser; motor kodu DEĞİŞMEZ.
Şifreler burada maskelenir (Bölüm 20.2), asla ham gönderilmez.
"""
from __future__ import annotations

from abc import ABC, abstractmethod

from threatnet_shared.schemas import RawEvent


class Parser(ABC):
    sensor_type: str

    @abstractmethod
    def parse(self, line: str) -> RawEvent | None:
        """Log satırını RawEvent'e çevirir; ilgisiz satırlar için None döner."""
