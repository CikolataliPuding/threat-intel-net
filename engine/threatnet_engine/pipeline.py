"""Pipes and Filters hattı (PROJECT_SPEC Bölüm 13).

Normalizer -> Enricher -> Scorer -> DecisionMaker -> Persister -> Publisher
Bir filtre None dönerse olay hattan düşer (ör. yinelenen olay).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from threatnet_shared.schemas import Decision, EnrichmentResult, NormalizedEvent, ScoreBreakdown


@dataclass
class PipelineContext:
    event: NormalizedEvent
    enrichment: EnrichmentResult | None = None
    breakdown: ScoreBreakdown | None = None
    decision: Decision | None = None
    notes: list[str] = field(default_factory=list)


class Filter(Protocol):
    name: str

    async def process(self, ctx: PipelineContext) -> PipelineContext | None: ...


class Pipeline:
    def __init__(self, filters: list[Filter]) -> None:
        self._filters = filters

    async def run(self, ctx: PipelineContext) -> PipelineContext | None:
        for f in self._filters:
            result = await f.process(ctx)
            if result is None:
                return None
            ctx = result
        return ctx
