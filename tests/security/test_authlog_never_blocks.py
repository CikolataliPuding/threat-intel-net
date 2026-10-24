"""QS-03 (auth_log part) / NFR-03 / ADR-017: an IP seen only by `auth_log` is never auto-blocked.

A real user who mistypes a password must not get blocked (Section 13.3, `source_confidence`
0.5); the same IP can still be blocked once honeypots also see it (Section 25 scenario).
Lines go through the real `AuthLogParser` and the engine core, in memory.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sensors" / "sensor-agent"))
sys.path.insert(0, str(ROOT / "tests" / "unit"))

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
from parsers.authlog_parser import AuthLogParser
from threatnet_engine.decide.policy import DecisionMaker
from threatnet_engine.normalize.normalizer import Normalizer, SensorRecord
from threatnet_engine.pipeline import Pipeline, PipelineContext
from threatnet_engine.score.strategies.weighted import Scorer, WeightedScoringStrategy
from threatnet_shared.enums import Outcome, SensorStatus

IP = "172.30.0.15"
LINE = (
    "2026-10-05T03:12:00+00:00 web-prod-01 sshd[1201]: "
    f"Failed password for root from {IP} port 51234 ssh2"
)


class _WorstReputation:
    name = "test_reputation"

    async def process(self, ctx: PipelineContext) -> PipelineContext | None:
        ctx.enrichment = abuse(100)
        return ctx


def _setup() -> tuple[Normalizer, Pipeline]:
    registry = FakeRegistry()
    registry.sensors["auth-01"] = SensorRecord("auth_log", "dmz", SensorStatus.ACTIVE)
    normalizer = Normalizer(
        real_policy,
        registry,
        FakeProcessed(),
        FakeWhitelist(),
        FakeWindows(),
        FakeIndicators(),
        fixed_clock,
    )
    pipeline = Pipeline(
        [_WorstReputation(), Scorer(WeightedScoringStrategy()), DecisionMaker(fixed_clock)]
    )
    return normalizer, pipeline


async def test_heavy_auth_log_failures_never_become_a_block() -> None:
    normalizer, pipeline = _setup()
    parser = AuthLogParser("auth-01")
    outcomes = []
    for _ in range(200):
        raw = parser.parse(LINE)
        assert raw is not None
        ctx = await normalizer.normalize(raw, amqp_user_id="auth-01")
        assert ctx is not None
        result = await pipeline.run(ctx)
        assert result is not None
        assert result.decision is not None
        assert result.event.source_confidence == 0.5
        outcomes.append(result.decision.outcome)
    assert Outcome.AUTO_BLOCK not in outcomes
    assert set(outcomes) <= {Outcome.MONITOR, Outcome.PENDING_APPROVAL}


async def test_the_same_ip_is_blocked_once_two_honeypots_also_see_it() -> None:
    normalizer, pipeline = _setup()
    parser = AuthLogParser("auth-01")
    last = None
    signals = [
        parser.parse(LINE),
        raw_event(sensor_id="ssh-01", event_type="command", src_ip=IP),
        raw_event(sensor_id="ssh-02", event_type="command", src_ip=IP),
    ]
    for raw in signals:
        assert raw is not None
        ctx = await normalizer.normalize(raw, amqp_user_id=raw.sensor_id)
        assert ctx is not None
        last = await pipeline.run(ctx)
    assert last is not None
    assert last.decision is not None
    assert last.decision.outcome is Outcome.AUTO_BLOCK
