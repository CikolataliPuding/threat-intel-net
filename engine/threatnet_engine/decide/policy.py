"""Decision policy (PROJECT_SPEC Section 13.4, ADR-004, ADR-010, ADR-005). ORDER MATTERS:

1 whitelisted -> MONITOR
2 source_confidence == 0 (quarantined/disabled sensor) -> MONITOR
3 zone rule `alert` (internal) -> ALERT, whatever the score; if an alert for this IP is still
  open (ALERTED), no new decision, only the score is updated
4 active block exists -> no new decision, only the score is updated
5 PENDING_APPROVAL and score >= auto_block_threshold -> escalate to AUTO_BLOCK;
  PENDING_APPROVAL and score below it -> no new decision, only the score is updated
6 score >= auto_block_threshold -> AUTO_BLOCK
7 approval_threshold <= score -> PENDING_APPROVAL
8 otherwise -> MONITOR

Safety rules (1-3) come before score rules, so no threshold change can block a whitelisted IP or
act on a quarantined sensor. Thresholds, zone rules and TTLs come from the policy.

Across two engine instances, rules 4-5 hold because the decision and its write run under a row
lock on the IP's indicator (Section 13.4, decided in #104); that lock belongs to the persistence
step (weeks 8-9). This module is the pure rule evaluation.
"""

from __future__ import annotations

from datetime import UTC, datetime

from threatnet_shared.enums import IndicatorState, Outcome
from threatnet_shared.schemas import Decision, PolicyConfig, ScoreBreakdown

from ..clock import Clock
from ..pipeline import IndicatorSnapshot, PipelineContext

SCORE_BASED = "score_based"
ALERT_RULE = "alert"


def block_ttl_seconds(policy: PolicyConfig, previous_blocks: int) -> int:
    """First block `initial`, each further block × `multiplier`, capped at `max` (ADR-005)."""
    ttl = policy.ttl
    return int(min(ttl.initial_seconds * ttl.multiplier**previous_blocks, ttl.max_seconds))


def has_active_block(indicator: IndicatorSnapshot | None, now: datetime) -> bool:
    if indicator is None or indicator.state != IndicatorState.BLOCKED:
        return False
    return indicator.block_expires_at is None or indicator.block_expires_at > now


def evaluate(
    policy: PolicyConfig,
    breakdown: ScoreBreakdown,
    *,
    whitelisted: bool,
    zone: str,
    indicator: IndicatorSnapshot | None,
    now: datetime,
) -> tuple[Outcome, str] | None:
    """The rule that applies, as (outcome, reason); None = no new decision, only the score is
    updated (an open alert, an active block, or a pending approval that is not escalated)."""
    decision = policy.decision
    score = breakdown.total
    if whitelisted:
        return Outcome.MONITOR, "whitelisted"
    if breakdown.source_confidence == 0:
        return Outcome.MONITOR, "sensor_not_active"
    if decision.zone_rules.get(zone, SCORE_BASED) == ALERT_RULE:
        if indicator is not None and indicator.state == IndicatorState.ALERTED:
            return None  # the open alert already has the analyst's attention (spec 2.10)
        return Outcome.ALERT, f"{zone}_zone"
    if has_active_block(indicator, now):
        return None
    auto, approval = decision.auto_block_threshold, decision.approval_threshold
    if indicator is not None and indicator.state == IndicatorState.PENDING_APPROVAL:
        if score < auto:
            return None  # one entry per IP in the approval queue (spec 2.10)
        return Outcome.AUTO_BLOCK, f"pending_escalated:score>={auto}"
    if score >= auto:
        return Outcome.AUTO_BLOCK, f"score>={auto}"
    if score >= approval:
        return Outcome.PENDING_APPROVAL, f"{approval}<=score<{auto}"
    return Outcome.MONITOR, f"score<{approval}"


class DecisionMaker:
    name = "decision_maker"

    def __init__(self, clock: Clock) -> None:
        self._clock = clock

    async def process(self, ctx: PipelineContext) -> PipelineContext | None:
        if ctx.breakdown is None:
            raise RuntimeError("DecisionMaker needs a score breakdown; Scorer must run first")
        now = datetime.fromtimestamp(self._clock(), UTC)
        result = evaluate(
            ctx.policy,
            ctx.breakdown,
            whitelisted=ctx.event.is_whitelisted,
            zone=ctx.event.sensor_zone,
            indicator=ctx.indicator,
            now=now,
        )
        if result is None:
            ctx.notes.append("no new decision: score updated only")
            return ctx
        outcome, reason = result
        previous_blocks = ctx.indicator.block_count if ctx.indicator else 0
        ctx.decision = Decision(
            ip=ctx.event.src_ip,
            score=ctx.breakdown.total,
            breakdown=ctx.breakdown,
            outcome=outcome,
            ttl_seconds=(
                block_ttl_seconds(ctx.policy, previous_blocks)
                if outcome == Outcome.AUTO_BLOCK
                else None
            ),
            strategy=ctx.policy.scoring.strategy,
            policy_version=ctx.policy.version,
            triggering_event_id=ctx.event.event_id,
            reason=reason,
            created_at=now,  # = decided_at (Section 22.3), set here, not by the database
        )
        return ctx
