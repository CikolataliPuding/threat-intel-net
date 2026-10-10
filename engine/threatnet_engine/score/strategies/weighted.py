"""weighted_v1 scoring strategy (PROJECT_SPEC Section 13.3).

Weights, event scores and thresholds come from policy.yaml; NO magic numbers here.
Without reputation data the remaining weights are renormalized.
score = min(100, round(raw * source_confidence))
"""

from __future__ import annotations

from typing import Any

from threatnet_shared.schemas import ScoreBreakdown

from ...pipeline import PipelineContext


class WeightedScoringStrategy:
    name = "weighted_v1"

    def __init__(self, policy: dict[str, Any]) -> None:
        self._policy = policy

    def score(self, ctx: PipelineContext) -> ScoreBreakdown:
        raise NotImplementedError("TODO(spec: Section 13.3)")
