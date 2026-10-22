# ADR-018: Adding `total` and `repeat_offender_bonus` to the `ScoreBreakdown` schema

- **Status:** Accepted (2026-10-22, team lead)
- **Date:** 2026-09-23 (proposed), 2026-10-22 (accepted)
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
Option 1: add `repeat_offender_bonus: int = 0` and `total: int`, because it is the only option in
which every stored decision can be recomputed from its own breakdown, with the policy version it
was made with, and without a second copy of the scoring logic.

- `reputation` may be `None` when there is no reputation data (`completeness == "none"`); then
  `weights_used` holds the renormalized weights (Section 13.3).
- With these fields the breakdown contains every input of the Section 13.3 formula:
  `score = min(100, round((Σ weight × component + repeat_offender_bonus) × source_confidence))`.
- **`total` must always equal `Decision.score`.** This is enforced in the `Decision` schema itself
  (a Pydantic validator in `shared/threatnet_shared/schemas.py`), so no producer — engine, panel or
  a test fixture — can emit an inconsistent decision, and it is pinned by a contract test. JSON
  Schema cannot express a cross-field equality, so this one rule lives in Pydantic only.
- Whether the components add up to `total` is specific to `weighted_v1`; it is checked in the
  scoring strategy's unit tests (weeks 8–9), not in the schema, so another strategy is not
  constrained by it.

## Consequences
- Positive: Every decision is self-explanatory; no extra computation for the panel or audit.
- Negative / accepted trade-off: Data duplication between `total` and `Decision.score`; the
  inconsistency risk is removed by the schema validator.
- Affected quality attributes: Traceability (+), usability (+), simplicity (−, minor).
- Done on acceptance: the Section 10.4 example is corrected (its numbers did not add up: the
  components give 79.2, it showed 86; with the repeat-offender bonus they give 89, which is what
  the corrected example shows); the validator and its contract test are added.
- Dissenting view: none recorded. No decision meeting was held; decided by the team lead on
  2026-10-22 (`docs/meetings/2026-10-22-adr-decisions.md`).
- Condition for revisiting: A second, non-weighted strategy (e.g. rule-based) is added and these
  fields become meaningless.
