"""The engine core end to end, in memory: RawEvents -> Normalizer -> Scorer -> DecisionMaker.

Section 31 demo step "Brute-force": the score rises and the IP is blocked once it reaches a
third sensor. Enrichment is the mock reputation the lab uses for private IPs (Section 13.2);
the real Enricher (ADR-006) plugs in between Normalizer and Scorer.
"""

from __future__ import annotations

from engine_fakes import (
    FakeIndicators,
    FakeProcessed,
    FakeRegistry,
    FakeWhitelist,
    FakeWindows,
    abuse,
    fixed_clock,
    raw_event,
    real_policy,
)
from threatnet_engine.decide.policy import DecisionMaker
from threatnet_engine.normalize.normalizer import Normalizer
from threatnet_engine.pipeline import Pipeline, PipelineContext
from threatnet_engine.score.strategies.weighted import Scorer, WeightedScoringStrategy
from threatnet_shared.enums import Outcome


class MockReputation:
    """Stands in for the Enricher: lab IP 172.30.0.15 has reputation 92."""

    name = "mock_enricher"

    async def process(self, ctx: PipelineContext) -> PipelineContext | None:
        ctx.enrichment = abuse(92)
        return ctx


async def test_brute_force_across_sensors_ends_in_a_block() -> None:
    normalizer = Normalizer(
        real_policy,
        FakeRegistry(),
        FakeProcessed(),
        FakeWhitelist(),
        FakeWindows(),
        FakeIndicators(),
        fixed_clock,
    )
    pipeline = Pipeline(
        [MockReputation(), Scorer(WeightedScoringStrategy()), DecisionMaker(fixed_clock)]
    )
    attack = [
        ("ssh-01", "login_failed"),
        ("ssh-01", "login_failed"),
        ("ssh-01", "login_success"),
        ("ssh-02", "login_failed"),
        ("ssh-02", "command"),
        ("http-01", "http_exploit_attempt"),
    ]
    outcomes = []
    for sensor, event_type in attack:
        raw = raw_event(sensor_id=sensor, event_type=event_type)
        ctx = await normalizer.normalize(raw, amqp_user_id=sensor)
        assert ctx is not None
        ctx = await pipeline.run(ctx)
        assert ctx is not None and ctx.decision is not None
        outcomes.append((ctx.decision.score, ctx.decision.outcome))

    assert outcomes[0] == (41, Outcome.MONITOR)  # 0.40 × 22 + 0.35 × 92 = 8.8 + 32.2
    assert outcomes[2] == (60, Outcome.PENDING_APPROVAL)  # logged in to the honeypot
    assert outcomes[4] == (79, Outcome.PENDING_APPROVAL)  # second sensor, command
    assert outcomes[5] == (89, Outcome.AUTO_BLOCK)  # third sensor


async def test_internal_contact_alerts_instead_of_blocking() -> None:  # UC-11, ADR-010
    normalizer = Normalizer(
        real_policy,
        FakeRegistry(),
        FakeProcessed(),
        FakeWhitelist(),
        FakeWindows(),
        FakeIndicators(),
        fixed_clock,
    )
    pipeline = Pipeline([Scorer(WeightedScoringStrategy()), DecisionMaker(fixed_clock)])
    raw = raw_event(sensor_id="ssh-int-01", event_type="connection", src_ip="10.10.5.23")
    ctx = await normalizer.normalize(raw, amqp_user_id="ssh-int-01")
    assert ctx is not None
    ctx = await pipeline.run(ctx)
    assert ctx is not None and ctx.decision is not None
    assert (ctx.decision.outcome, ctx.decision.reason) == (Outcome.ALERT, "internal_zone")
