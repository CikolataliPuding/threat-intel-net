# ADR-004: Three-tier decision policy (automatic block / analyst approval / monitor)

- **Status:** Accepted (2026-10-22, team lead)
- **Date:** 2026-10-17
- **Decision owner:** Team lead (Role 1)
- **Related requirements:** FR-09, FR-10, FR-11, FR-12, NFR-01, NFR-03, NFR-09, NFR-10, NFR-13;
  threats T-02, T-03, T-04, T-11 (Section 19)

## Context
The engine turns every event into a 0–100 score (Section 13.3). Something has to turn that score
into an action on a real firewall. The forces:

- **Speed.** Automated scanners finish reconnaissance in minutes; the business goal is protection
  outside working hours without a human (Section 27.1, goal 1). NFR-01 sets detection→block at
  mean < 10 s.
- **Cost of a wrong block.** A block on the perimeter can cut off a customer behind a NAT, a cloud
  IP that was reused, or the organization's own scanner (T-11). Network administrators asked for
  reversibility (Section 3), and SOC analysts must be able to trust the automation (Section 3,
  goal 2).
- **The score is never certain.** Reputation can be poisoned (T-04), a single sensor can be
  compromised (T-02), and source IPs can be spoofed for connection-only traffic (T-03).
- **Analyst capacity.** The target organizations have no 24/7 SOC (PROJECT_PLAN, Section 4);
  an approval queue that fills up overnight is as useless as no automation.
- **Explainability.** Every decision must show why it was taken (NFR-08, NFR-13).

What the scoring model can produce (Section 13.3, weights 0.40 / 0.35 / 0.25,
`repeat_offender_bonus` +10) bounds the choice:

| Situation | Highest score, first time | With a block history (+10) |
|---|---|---|
| Reputation alone, no behaviour (T-04) | `0.35 × 100` = **35** | 45 |
| Connection-only traffic from a public IP seen by 3+ sensors (T-03; tier 0 skips external lookups, so reputation is excluded and the weights are renormalized) | `0.615 × 10 + 0.385 × 100` ≈ **45** | 55 |
| `auth_log` signal alone (`source_confidence` 0.5, ADR-017) | **50** | 55 |
| One sensor, worst behaviour, reputation 100 (T-02) | `0.40 × 100 + 0.35 × 100` = **75** | **85** |

(Lab IPs are private and get a mock reputation even for connection-only traffic, ADR-006; the
connection-only row is about real public IPs, which is where spoofing matters.)

## Considered Alternatives
1. **Fully automatic: one threshold, block everything above it.**
   - Pros: fastest; no analyst needed; simplest to implement and to measure.
   - Cons: one number has to separate "certain" from "suspicious". A low threshold blocks on weak
     evidence (a poisoned reputation plus one login); a high threshold lets the medium band go
     unanswered. No place for human judgement in exactly the cases where it helps most.
2. **Fully manual: every score above a floor goes to an analyst.**
   - Pros: no wrong automatic block, ever; analysts see everything.
   - Cons: protection stops when nobody is on shift, which defeats the first business goal; alert
     fatigue — mass scanners alone produce more cases than a small team can review; detection→
     block time becomes "until someone looks" (NFR-01 cannot be met).
3. **Three tiers: automatic block above a high threshold, analyst approval in the middle band,
   monitor below** (this decision).
   - Pros: clear cases are handled in seconds; ambiguous cases get a human; weak signals are only
     recorded. The bands can be tuned in `policy.yaml` without code.
   - Cons: two thresholds to choose and justify; a pending case can wait for hours; more states to
     implement and test (Section 24.3).

## Decision
Alternative 3, because it is the only option that blocks clear attacks without a human while
keeping a human in the loop for exactly the cases the score cannot settle.

**Thresholds** (`policy.yaml > decision`, Section 17.2): `auto_block_threshold = 80`,
`approval_threshold = 50`. They are not arbitrary; they follow from the table above:

- **50** sits just above everything a *first-time* IP can reach without a completed interaction or
  with external data alone: reputation-only (35) and spoofable connection-only traffic across all
  sensors (≈ 45) end in `MONITOR` (NFR-10). With a block history these cases can reach the
  approval queue (45–55), never an automatic block. An `auth_log`-only IP reaches at most the
  approval queue (NFR-03).
- **80** sits above what one sensor can produce for an IP that was never blocked (75), so the first
  automatic block always needs corroboration from at least a second sensor (T-02). The worked
  example in Section 13.3 crosses 80 exactly when a third sensor sees the IP (79 → 89). Every row
  in the table stays below 80 except one: a single sensor reporting an IP that was blocked before.

**Rule order** (Section 13.4) — the first matching rule wins, and the order is part of the
decision:

1. whitelisted → `MONITOR` (FR-10; never overridden by any score);
2. sensor quarantined or disabled (`source_confidence = 0`) → `MONITOR` (NFR-09);
3. internal zone → `ALERT`, independent of the score (ADR-010);
4. an active block already exists → no new decision, only the score is updated (idempotent);
5. a pending approval exists and the score has risen to ≥ 80 → escalate to `AUTO_BLOCK`;
6. score ≥ 80 → `AUTO_BLOCK`;
7. 50 ≤ score < 80 → `PENDING_APPROVAL`;
8. score < 50 → `MONITOR`.

Safety rules come before score rules, so no threshold change can ever block a whitelisted IP or
act on a quarantined sensor.

**Pending approvals** wait `approval_timeout_minutes` (240) and then fall back to `MONITORING`,
marked "timed out" (UC-03 3c). Whether a timeout should instead escalate is decided separately
(#10, week 5); this ADR only requires that a pending case never waits forever.

Every block is time-limited and escalates for repeat offenders (ADR-005), so even an automatic
block is a reversible, bounded action; an analyst can lift it with one click (FR-12).

## Consequences
- Positive:
  - Clear attacks are blocked in seconds without a human (NFR-01); medium cases get human
    judgement; weak signals cost nobody any time.
  - The anti-abuse properties follow from the arithmetic, not from hope: reputation alone,
    spoofed connection-only traffic and an `auth_log`-only signal can never cause an automatic
    block, and a single sensor cannot do it for an IP without a block history (T-02, T-03, T-04,
    NFR-03, NFR-10). `tests/unit/test_policy.py` (week 8–9) must pin these cases, so a weight or
    threshold change that breaks one of them fails CI.
  - Every decision carries its rule (`reason`), score breakdown and `policy_version`, so the
    analyst sees which band and which rule applied (NFR-08, NFR-13).
- Negative / accepted trade-off:
  - **Speed is traded for correctness in the middle band:** an attacker scoring 50–79 is not blocked
    until an analyst acts or new evidence pushes the score to 80. At night that can mean hours.
  - **A repeat offender can be blocked by one sensor** (85 ≥ 80), and its weak signals can reach
    the approval queue (45–55). Accepted: the IP was already judged malicious once, and every block
    is time-limited (ADR-005). It does weaken T-02 for IPs with a block history; reported as part
    of ATAM risk R-01.
  - **The thresholds are sensitivity points** (Section 27.3): a small change moves cases between
    automatic and manual handling. They are kept in `policy.yaml` and every decision records the
    policy version it used, so a change is visible and reversible.
  - Two thresholds and eight rules mean more states and more tests (Section 24.3, `test_policy.py`).
- Affected quality attributes: correctness (+), security (+), traceability (+), performance (−, in
  the middle band), usability (+, analysts only see the cases that need them).
- **Section 36 item "Will the thresholds 80/50 be tuned after lab tests?":** they stay at 80/50 as
  derived above. They are re-evaluated once, after QS-01 and QS-03 are measured (week 11). A
  change is a `policy.yaml` change plus an update of this ADR's table and rationale; it needs no
  code change.
- Dissenting view: none recorded. No decision meeting was held; the owner answered the review questions in writing on 2026-10-22 and the team lead accepted the decision (`docs/meetings/2026-10-22-adr-decisions.md`).
- Condition for revisiting the decision: lab tests (QS-03, demo scenarios) show legitimate IPs
  reaching `AUTO_BLOCK`, or the approval queue regularly holds more cases than analysts clear in a
  shift; or the scoring weights change (ADR-017, `weighted_v1` replaced), which invalidates the
  table above.

## Amendment 2026-10-23 (spec 2.10)
Found while implementing the rules: with the rules as first written, every further event of an IP
that is already `PENDING_APPROVAL` produced a new `PENDING_APPROVAL` decision, so the approval
queue would hold many entries for one IP. Rule 5 now reads: a pending approval is escalated to
`AUTO_BLOCK` when the score reaches the threshold; otherwise no new decision is produced and only
the score is updated. The thresholds and the guarantees in the table above are unchanged.
Decided by the team lead.
