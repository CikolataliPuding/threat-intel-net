"""Decision policy (Section 13.4): rule order, thresholds, TTL, and the ADR-004 guarantees.

The ADR-004 table is pinned here: if a weight or threshold change breaks one of these cases, CI
fails before the change can reach a firewall.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from engine_fakes import NOW, abuse, context, fixed_clock, real_policy
from threatnet_engine.decide.policy import DecisionMaker, block_ttl_seconds, evaluate
from threatnet_engine.pipeline import IndicatorSnapshot
from threatnet_engine.score.strategies.weighted import WeightedScoringStrategy
from threatnet_shared.enums import IndicatorState, Outcome, SensorStatus
from threatnet_shared.schemas import ScoreBreakdown

POLICY = real_policy()
STRATEGY = WeightedScoringStrategy()


def breakdown(total: int, confidence: float = 1.0) -> ScoreBreakdown:
    return ScoreBreakdown(
        behavior=0,
        reputation=None,
        spread=0,
        weights_used={},
        source_confidence=confidence,
        total=total,
    )


def outcome(total: int, **kw: object) -> Outcome | None:
    result = evaluate(
        POLICY,
        breakdown(total, kw.pop("confidence", 1.0)),  # type: ignore[arg-type]
        whitelisted=bool(kw.pop("whitelisted", False)),
        zone=str(kw.pop("zone", "dmz")),
        indicator=kw.pop("indicator", None),  # type: ignore[arg-type]
        now=NOW,
    )
    return None if result is None else result[0]


# --- ADR-004: what can and cannot cause an automatic block --------------------------------


def score_of(**kw: object) -> int:
    return STRATEGY.score(context(**kw)).total  # type: ignore[arg-type]


def test_reputation_alone_never_blocks() -> None:  # T-04, NFR-10
    assert outcome(score_of(events={"connection": 1}, enrichment=abuse(100))) == Outcome.MONITOR


def test_spoofable_connection_only_traffic_never_blocks() -> None:  # T-03, NFR-10
    total = score_of(events={"connection": 500}, sensors=5)  # tier 0: no reputation looked up
    assert total == 45
    assert outcome(total) == Outcome.MONITOR


def test_auth_log_alone_never_auto_blocks() -> None:  # NFR-03, QS-03
    total = score_of(events={"file_download": 1}, sensors=3, enrichment=abuse(100), confidence=0.5)
    assert outcome(total) == Outcome.PENDING_APPROVAL


def test_one_first_time_sensor_needs_a_human() -> None:  # T-02
    total = score_of(events={"file_download": 1}, sensors=1, enrichment=abuse(100))
    assert total == 75
    assert outcome(total) == Outcome.PENDING_APPROVAL


def test_one_sensor_can_block_a_repeat_offender() -> None:  # the accepted exception (ADR-004)
    history = IndicatorSnapshot(state=IndicatorState.EXPIRED, block_count=1)
    total = score_of(events={"file_download": 1}, enrichment=abuse(100), indicator=history)
    assert total == 85
    assert outcome(total, indicator=history) == Outcome.AUTO_BLOCK


# --- Rule order --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("total", "expected"),
    [
        (100, Outcome.AUTO_BLOCK),
        (80, Outcome.AUTO_BLOCK),
        (79, Outcome.PENDING_APPROVAL),
        (50, Outcome.PENDING_APPROVAL),
        (49, Outcome.MONITOR),
        (0, Outcome.MONITOR),
    ],
)
def test_thresholds(total: int, expected: Outcome) -> None:
    assert outcome(total) == expected


def test_rule_1_whitelist_beats_any_score() -> None:
    assert outcome(100, whitelisted=True) == Outcome.MONITOR
    assert outcome(100, whitelisted=True, zone="internal") == Outcome.MONITOR


def test_rule_2_inactive_sensor_beats_zone_and_score() -> None:
    assert outcome(0, confidence=0.0, zone="internal") == Outcome.MONITOR


def test_rule_3_internal_zone_alerts_whatever_the_score() -> None:  # ADR-010
    assert outcome(5, zone="internal") == Outcome.ALERT
    assert outcome(100, zone="internal") == Outcome.ALERT


def test_rule_4_active_block_produces_no_new_decision() -> None:
    blocked = IndicatorSnapshot(IndicatorState.BLOCKED, 1, NOW + timedelta(minutes=30))
    assert outcome(100, indicator=blocked) is None


def test_expired_block_allows_a_new_decision() -> None:
    stale = IndicatorSnapshot(IndicatorState.BLOCKED, 1, NOW - timedelta(seconds=1))
    assert outcome(90, indicator=stale) == Outcome.AUTO_BLOCK


def test_rule_5_pending_approval_escalates() -> None:
    pending = IndicatorSnapshot(IndicatorState.PENDING_APPROVAL)
    result = evaluate(
        POLICY, breakdown(85), whitelisted=False, zone="dmz", indicator=pending, now=NOW
    )
    assert result == (Outcome.AUTO_BLOCK, "pending_escalated:score>=80")


# --- One open item per IP (spec 2.10) ----------------------------------------------------


def test_pending_approval_below_the_threshold_produces_no_new_decision() -> None:
    pending = IndicatorSnapshot(IndicatorState.PENDING_APPROVAL)
    assert outcome(65, indicator=pending) is None
    assert outcome(79, indicator=pending) is None


def test_open_internal_alert_produces_no_new_alert() -> None:
    open_alert = IndicatorSnapshot(IndicatorState.ALERTED)
    assert outcome(90, zone="internal", indicator=open_alert) is None


def test_closed_alert_allows_a_new_alert() -> None:
    closed = IndicatorSnapshot(IndicatorState.MONITORING)  # the analyst closed it (Section 24.3)
    assert outcome(10, zone="internal", indicator=closed) == Outcome.ALERT


def test_whitelist_still_wins_over_an_open_item() -> None:
    pending = IndicatorSnapshot(IndicatorState.PENDING_APPROVAL)
    assert outcome(95, whitelisted=True, indicator=pending) == Outcome.MONITOR


# --- TTL (ADR-005) -----------------------------------------------------------------------


@pytest.mark.parametrize(("previous", "ttl"), [(0, 3600), (1, 7200), (3, 28800), (10, 86400)])
def test_ttl_doubles_and_is_capped(previous: int, ttl: int) -> None:
    assert block_ttl_seconds(POLICY, previous) == ttl


# --- The Decision object -----------------------------------------------------------------


async def test_decision_carries_its_rationale() -> None:
    ctx = context(events={"command": 1}, sensors=3, enrichment=abuse(92))
    ctx.breakdown = STRATEGY.score(ctx)
    ctx = await DecisionMaker(fixed_clock).process(ctx)  # type: ignore[assignment]
    d = ctx.decision
    assert d is not None
    assert (d.outcome, d.score, d.reason, d.ttl_seconds) == (
        Outcome.AUTO_BLOCK,
        89,
        "score>=80",
        3600,
    )
    assert d.breakdown.total == d.score  # ADR-018
    assert d.policy_version == POLICY.version
    assert d.triggering_event_id == ctx.event.event_id
    assert d.created_at == NOW  # = decided_at, set by the decision step (Section 22.3)


async def test_only_auto_block_carries_a_ttl() -> None:
    ctx = context(events={"login_failed": 3}, status=SensorStatus.ACTIVE)
    ctx.breakdown = STRATEGY.score(ctx)
    ctx = await DecisionMaker(fixed_clock).process(ctx)  # type: ignore[assignment]
    assert ctx.decision is not None
    assert ctx.decision.outcome == Outcome.MONITOR
    assert ctx.decision.ttl_seconds is None
