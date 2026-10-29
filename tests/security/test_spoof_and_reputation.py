"""QS-10 / NFR-10 / T-03 / T-04: spoofing and reputation poisoning never reach AUTO_BLOCK.

(a) A SYN-only scan with a spoofed source IP produces `connection` events only; the worst
    case is one spoofed IP reaching every sensor.
(b) A single `connection` from an IP whose external reputation is 100 must not be blocked.
Reputation alone is capped by its weight (Section 13.3); behavior has to contribute.
Runs on the engine core in memory, with the policy the repository ships (policy/policy.yaml).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "unit"))

from engine_fakes import abuse, context, fixed_clock
from threatnet_engine.decide.policy import DecisionMaker
from threatnet_engine.pipeline import Pipeline, PipelineContext
from threatnet_engine.score.strategies.weighted import Scorer, WeightedScoringStrategy
from threatnet_shared.enums import Outcome


async def _decide(ctx: PipelineContext) -> tuple[int, Outcome]:
    pipeline = Pipeline([Scorer(WeightedScoringStrategy()), DecisionMaker(fixed_clock)])
    result = await pipeline.run(ctx)
    assert result is not None
    assert result.decision is not None
    return result.decision.score, result.decision.outcome


@pytest.mark.parametrize("event_type", ["connection", "http_probe"])
@pytest.mark.parametrize("sensors", [1, 2, 3, 10])
@pytest.mark.parametrize("count", [1, 50, 5000])
@pytest.mark.parametrize("reputation", [0, 100])
async def test_probe_only_traffic_is_never_auto_blocked(
    event_type: str, sensors: int, count: int, reputation: int
) -> None:  # QS-10 (a)+(b), T-03
    ctx = context(events={event_type: count}, sensors=sensors, enrichment=abuse(reputation))
    _, outcome = await _decide(ctx)
    assert outcome is not Outcome.AUTO_BLOCK


async def test_single_connection_with_worst_reputation_is_only_monitored() -> None:  # QS-10 (b)
    ctx = context(events={"connection": 1}, sensors=1, enrichment=abuse(100))
    score, outcome = await _decide(ctx)
    assert outcome is Outcome.MONITOR
    assert score < 50


async def test_reputation_alone_cannot_reach_the_approval_threshold() -> None:  # T-04
    ctx = context(events={}, sensors=1, enrichment=abuse(100))
    score, outcome = await _decide(ctx)
    assert outcome is Outcome.MONITOR
    assert score <= 35  # 0.35 x 100


async def test_spoofed_probe_cannot_push_a_pending_decision_to_a_block() -> None:  # T-03
    ctx = context(events={"connection": 5000}, sensors=3, enrichment=abuse(100))
    _, outcome = await _decide(ctx)
    assert outcome in {Outcome.MONITOR, Outcome.PENDING_APPROVAL}
