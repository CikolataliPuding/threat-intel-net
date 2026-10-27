"""weighted_v1 scoring strategy (PROJECT_SPEC Section 13.3, ADR-004, ADR-017, ADR-018).

    score = min(100, round_half_up((Σ weight × component + repeat_offender_bonus) × source_confidence))

Weights, event scores and spread scores come from the policy the event is processed with;
NO magic numbers here. Without reputation data (`completeness == "none"`) reputation is excluded
and the remaining weights are renormalized. The breakdown holds every input of the formula, so
the score can be recomputed from it (ADR-018).
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from typing import Protocol

from threatnet_shared.enums import Completeness, ProviderStatus
from threatnet_shared.schemas import (
    EnrichmentResult,
    RepeatedEventScore,
    ScoreBreakdown,
    ScoringConfig,
)

from ...pipeline import PipelineContext

_USABLE = {ProviderStatus.OK, ProviderStatus.CACHED}
_MAX = 100


def round_half_up(value: float) -> int:
    """Rounding an analyst can redo by hand: x.5 goes up (Python's round() would go to even)."""
    return math.floor(value + 0.5)


def behavior_score(event_counts: dict[str, int], scoring: ScoringConfig) -> int:
    """The heaviest event type in the window; repeated types add per event up to their cap."""
    scores = []
    for event_type, count in event_counts.items():
        if count <= 0:
            continue
        rule = scoring.event_scores.get(event_type, scoring.unknown_event_score)
        if isinstance(rule, RepeatedEventScore):
            scores.append(min(rule.max, rule.base + rule.per_event * count))
        else:
            scores.append(rule)
    return max(scores, default=0)


def spread_score(distinct_sensors: int, scoring: ScoringConfig) -> int:
    """`spread_scores: {"1": 0, "2": 60, "3+": 100}` — an exact count wins over an `N+` key."""
    table = scoring.spread_scores
    if str(distinct_sensors) in table:
        return table[str(distinct_sensors)]
    open_ended = [
        (int(key[:-1]), value)
        for key, value in table.items()
        if key.endswith("+") and int(key[:-1]) <= distinct_sensors
    ]
    return max(open_ended)[1] if open_ended else 0


def reputation_score(enrichment: EnrichmentResult | None) -> int | None:
    """max(abuse_confidence, vt_malicious_ratio × 100) over usable providers; None = no data."""
    if enrichment is None or enrichment.completeness == Completeness.NONE:
        return None
    values = list(_provider_values(enrichment))
    if not values:
        return None
    return min(_MAX, round_half_up(max(values)))


def _provider_values(enrichment: EnrichmentResult) -> Iterable[float]:
    for result in enrichment.providers.values():
        if result.status not in _USABLE:
            continue
        extra = result.model_extra or {}
        confidence = extra.get("abuse_confidence")
        if isinstance(confidence, int | float):
            yield float(confidence)
        stats = extra.get("last_analysis_stats")
        if isinstance(stats, dict):
            total = sum(v for v in stats.values() if isinstance(v, int | float))
            if total > 0:
                malicious = float(stats.get("malicious", 0))
                suspicious = float(stats.get("suspicious", 0))
                yield (malicious + 0.5 * suspicious) / total * _MAX


class WeightedScoringStrategy:
    name = "weighted_v1"

    def score(self, ctx: PipelineContext) -> ScoreBreakdown:
        scoring = ctx.policy.scoring
        behavior = behavior_score(ctx.window.event_counts, scoring)
        spread = spread_score(ctx.window.distinct_sensors, scoring)
        reputation = reputation_score(ctx.enrichment)

        w = scoring.weights
        if reputation is None:
            kept = w.behavior + w.spread
            weights = {"behavior": w.behavior / kept, "spread": w.spread / kept}
            raw = weights["behavior"] * behavior + weights["spread"] * spread
        else:
            weights = {"behavior": w.behavior, "reputation": w.reputation, "spread": w.spread}
            raw = w.behavior * behavior + w.reputation * reputation + w.spread * spread

        previously_blocked = ctx.indicator is not None and ctx.indicator.block_count > 0
        bonus = scoring.repeat_offender_bonus if previously_blocked else 0
        confidence = ctx.event.source_confidence
        total = min(_MAX, round_half_up((raw + bonus) * confidence))
        return ScoreBreakdown(
            behavior=behavior,
            reputation=reputation,
            spread=spread,
            weights_used=weights,
            source_confidence=confidence,
            repeat_offender_bonus=bonus,
            total=total,
        )


class ScoringStrategy(Protocol):
    """A scoring model (Strategy pattern, Section 13.3). A new model is a new class with a new
    `name`; the Scorer, the pipeline and the decision step do not change (Section 34, rule 3)."""

    name: str

    def score(self, ctx: PipelineContext) -> ScoreBreakdown: ...


class Scorer:
    """Pipeline filter around the active strategy (Strategy pattern, Section 13.3)."""

    name = "scorer"

    def __init__(self, strategy: ScoringStrategy) -> None:
        self._strategy = strategy

    async def process(self, ctx: PipelineContext) -> PipelineContext | None:
        ctx.breakdown = self._strategy.score(ctx)
        return ctx
