# ADR-018: Adding `total` and `repeat_offender_bonus` to the `ScoreBreakdown` schema

- **Status:** Proposed
- **Date:** 2026-09-23
- **Decision owner:** Team lead (Role 1)
- **Related requirements:** FR-08, NFR-08, NFR-13

## Context
The `breakdown` object in PROJECT_SPEC Section 10.4 only contains `behavior`, `reputation`,
`spread`, `weights_used` and `source_confidence`. The formula in Section 13.3, however, applies
two more steps: the repeat-offender bonus (`repeat_offender_bonus`, +10) and clamping with
`min(100, …)`. If these steps are not visible in the breakdown, an analyst cannot recompute the
score from its components in the panel — e.g. a score whose components add up to 75 but is
stored as 85 cannot be explained. This weakens traceability (NFR-08) and the "reach the rationale
within 2 clicks" goal (NFR-13). The skeleton `shared/threatnet_shared/schemas.py` already contains
these fields; the gap between spec and code must be closed by this ADR (Section 34, Rule 2).

## Considered Alternatives
1. **Add the fields to the schema (additive only)** — The breakdown becomes self-contained; the
   panel does no computation. Since the new fields are additive (Section 18.2) the major
   `schema_version` does not change. Con: `total` duplicates `Decision.score`.
2. **Keep the schema as in the spec and recompute in the panel** — Schema stays minimal. Con: the
   scoring logic is written a second time in the panel; after a `policy.yaml` change old decisions
   are recomputed incorrectly. Conflicts with the single responsibility of the Strategy pattern
   (Section 13.3).
3. **Explain the breakdown with free-form `steps: list[str]`** — Flexible. Con: not machine
   verifiable, unsuitable for contract tests, inconsistent across strategies.

## Decision
Option 1: add `repeat_offender_bonus: int = 0` and `total: int`; `total` must always equal
`Decision.score` (enforced by a unit test). `reputation` may be `None` when there is no reputation
data (`completeness == "none"`).

## Consequences
- Positive: Every decision is self-explanatory; no extra computation for the panel or audit.
- Negative / accepted trade-off: Data duplication between `total` and `Decision.score`; the
  inconsistency risk is covered by a unit test.
- Affected quality attributes: Traceability (+), usability (+), simplicity (−, minor).
- If accepted: update the Section 10.4 example; add a `Decision.score == breakdown.total` test.
- Condition for revisiting: A second, non-weighted strategy (e.g. rule-based) is added and these
  fields become meaningless.
