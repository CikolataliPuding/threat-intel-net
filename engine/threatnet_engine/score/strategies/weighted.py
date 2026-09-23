"""weighted_v1 puanlama stratejisi (PROJECT_SPEC Bölüm 13.3).

Ağırlıklar, olay puanları ve eşikler policy.yaml'dan gelir; burada sabit sayı OLMAZ.
İtibar verisi yoksa kalan ağırlıklar normalleştirilir.
Skor = min(100, round(ham * source_confidence))
"""
from __future__ import annotations

from threatnet_shared.schemas import ScoreBreakdown

from ...pipeline import PipelineContext


class WeightedScoringStrategy:
    name = "weighted_v1"

    def __init__(self, policy: dict) -> None:
        self._policy = policy

    def score(self, ctx: PipelineContext) -> ScoreBreakdown:
        raise NotImplementedError("TODO(spec: Bölüm 13.3)")
