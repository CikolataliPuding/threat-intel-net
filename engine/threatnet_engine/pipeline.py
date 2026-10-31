"""Pipes and Filters pipeline (PROJECT_SPEC Section 13).

Normalizer -> Enricher -> Scorer -> DecisionMaker -> Persister -> Publisher
The Normalizer is the entry stage: it turns a `RawEvent` into a `NormalizedEvent` and creates the
`PipelineContext` (Section 13.1). Every later stage is a `Filter` on that context.
If a filter returns None the event leaves the pipeline (e.g. a duplicate event).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from threatnet_shared.enums import IndicatorState
from threatnet_shared.schemas import (
    Decision,
    EnrichmentResult,
    NormalizedEvent,
    PolicyConfig,
    ScoreBreakdown,
)


@dataclass(frozen=True)
class WindowSnapshot:
    """The IP's sliding windows after this event was counted (Section 13.1, step 7)."""

    event_counts: dict[str, int]  # event_type -> events in the behaviour window
    distinct_sensors: int  # sensors that saw the IP in the spread window


@dataclass(frozen=True)
class IndicatorSnapshot:
    """The IP's history: what the decision step needs (Section 13.4, rules 4-5) and what
    enrichment reports as internal history (Section 10.3)."""

    state: IndicatorState
    block_count: int = 0  # successful blocks so far (Section 14, conditional increment)
    block_expires_at: datetime | None = None  # end of the current block, if any
    first_seen: datetime | None = None  # `indicators.first_seen`; internal history (Section 10.3)


@dataclass
class PipelineContext:
    event: NormalizedEvent
    window: WindowSnapshot
    # The policy version this event is processed with, taken once when the event enters the
    # pipeline: an event in flight completes with the policy it started with (Section 17.3).
    policy: PolicyConfig
    indicator: IndicatorSnapshot | None = None  # None: the IP has never been seen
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
