"""weighted_v1 (Section 13.3): the worked examples, the components, and recomputability (ADR-018)."""

from __future__ import annotations

import pytest
from engine_fakes import abuse, context, real_policy
from threatnet_engine.pipeline import IndicatorSnapshot
from threatnet_engine.score.strategies.weighted import (
    WeightedScoringStrategy,
    behavior_score,
    reputation_score,
    round_half_up,
    spread_score,
)
from threatnet_shared.enums import Completeness, IndicatorState, ProviderStatus
from threatnet_shared.schemas import EnrichmentResult, ProviderResult, ScoreBreakdown

STRATEGY = WeightedScoringStrategy()
SCORING = real_policy().scoring
BLOCKED_BEFORE = IndicatorSnapshot(state=IndicatorState.EXPIRED, block_count=1)


def recompute(b: ScoreBreakdown) -> int:
    """What an analyst does by hand from a stored breakdown (ADR-018)."""
    components = {"behavior": b.behavior, "reputation": b.reputation, "spread": b.spread}
    raw = sum(w * (components[k] or 0) for k, w in b.weights_used.items())
    return min(100, round_half_up((raw + b.repeat_offender_bonus) * b.source_confidence))


@pytest.mark.parametrize(
    ("events", "sensors", "expected"),
    [
        # Section 13.3: brute force on 2 sensors + login to the honeypot, AbuseIPDB 92 -> 75
        ({"login_failed": 12, "login_success": 1}, 2, 75),
        # the same IP runs a command -> 79.2 -> 79
        ({"login_failed": 12, "login_success": 1, "command": 1}, 2, 79),
        # and touches a third sensor -> 89
        ({"login_failed": 12, "login_success": 1, "command": 1}, 3, 89),
    ],
)
def test_section_13_3_worked_example(events: dict[str, int], sensors: int, expected: int) -> None:
    b = STRATEGY.score(context(events=events, sensors=sensors, enrichment=abuse(92)))
    assert b.total == expected
    assert recompute(b) == b.total


def test_section_10_4_example_with_repeat_offender_bonus() -> None:
    # behaviour 80, reputation 92, spread 60, blocked before: 79.2 + 10 = 89.2 -> 89 (ADR-018)
    ctx = context(events={"command": 1}, sensors=2, enrichment=abuse(92), indicator=BLOCKED_BEFORE)
    b = STRATEGY.score(ctx)
    assert (b.behavior, b.reputation, b.spread, b.repeat_offender_bonus, b.total) == (
        80,
        92,
        60,
        10,
        89,
    )
    assert recompute(b) == 89


@pytest.mark.parametrize(
    ("events", "expected"),
    [
        ({"connection": 1}, 10),
        ({"http_probe": 3}, 10),
        ({"login_failed": 1}, 22),
        ({"login_failed": 15}, 50),  # 20 + 2 × 15 = 50
        ({"login_failed": 200}, 50),  # capped
        ({"http_exploit_attempt": 1}, 60),
        ({"connection": 5, "file_download": 1}, 100),  # heaviest type wins
        ({"smb_access": 1}, 15),  # unknown type: tolerant reader (Section 18.2)
        ({}, 0),
    ],
)
def test_behavior_score(events: dict[str, int], expected: int) -> None:
    assert behavior_score(events, SCORING) == expected


@pytest.mark.parametrize(("sensors", "expected"), [(0, 0), (1, 0), (2, 60), (3, 100), (7, 100)])
def test_spread_score(sensors: int, expected: int) -> None:
    assert spread_score(sensors, SCORING) == expected


def test_reputation_uses_the_higher_of_abuseipdb_and_virustotal() -> None:
    vt = ProviderResult(  # type: ignore[call-arg]
        status=ProviderStatus.OK,
        last_analysis_stats={"malicious": 30, "suspicious": 20, "harmless": 40, "undetected": 10},
    )
    enrichment = abuse(35)
    enrichment.providers["virustotal"] = vt
    assert reputation_score(enrichment) == 40  # (30 + 0.5 × 20) / 100 × 100 = 40 > 35


def test_failed_providers_do_not_count() -> None:
    enrichment = EnrichmentResult(
        ip="8.8.8.8",
        providers={"abuseipdb": ProviderResult(status=ProviderStatus.ERROR, abuse_confidence=99)},  # type: ignore[call-arg]
        completeness=Completeness.PARTIAL,
    )
    assert reputation_score(enrichment) is None


def test_without_reputation_the_weights_are_renormalized() -> None:
    b = STRATEGY.score(context(events={"connection": 1}, sensors=3))
    assert b.reputation is None
    assert set(b.weights_used) == {"behavior", "spread"}
    assert b.weights_used["behavior"] == pytest.approx(0.615, abs=1e-3)
    assert b.total == 45  # 0.615 × 10 + 0.385 × 100 = 44.6 -> 45 (ADR-004 table)
    assert recompute(b) == b.total


def test_source_confidence_scales_the_score() -> None:
    # an auth_log-only signal (0.5) never reaches more than half (ADR-017)
    ctx = context(events={"file_download": 1}, sensors=3, enrichment=abuse(100), confidence=0.5)
    assert STRATEGY.score(ctx).total == 50


def test_quarantined_sensor_scores_zero() -> None:
    ctx = context(events={"file_download": 1}, sensors=3, enrichment=abuse(100), confidence=0.0)
    assert STRATEGY.score(ctx).total == 0


def test_round_half_up_is_not_bankers_rounding() -> None:
    assert round(80.5) == 80  # Python's default would hide a point from the analyst
    assert round_half_up(80.5) == 81
    assert round_half_up(79.49) == 79
