"""Sensor parsers — normalization happens AT THE EDGE (ADR-013).

New sensor type = new parser; engine code does NOT change.
Passwords are masked here (Section 20.2) and never sent raw.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from threatnet_shared.schemas import RawEvent


class Parser(ABC):
    sensor_type: str

    @abstractmethod
    def parse(self, line: str) -> RawEvent | None:
        """Converts a log line to a RawEvent; returns None for irrelevant lines."""
