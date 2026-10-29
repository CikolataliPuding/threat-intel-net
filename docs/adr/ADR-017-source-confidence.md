# ADR-017: Per-source confidence factor (`source_confidence`)

- **Status:** Accepted (2026-10-27, team lead)
- **Date:** 2026-10-27
- **Decision owner:** Team lead (Role 1)
- **Related requirements:** FR-04, FR-08, FR-19, NFR-03, NFR-04, NFR-09; threats T-01, T-02,
  T-12; ADR-004, ADR-009, ADR-013 (Sections 12.1, 13.3, 13.4, 25)

## Context
Not every sensor is equally trustworthy, and the score has to reflect that:

- **Honeypots** see only traffic nobody legitimate should send (Section 2). Any interaction is
  suspicious; they are the primary signal.
- **A real server's `auth_log`** (Section 25, FR-19) sees real users too. A colleague who mistypes
  a password produces exactly the `login_failed` lines an attacker does. NFR-03: an `auth_log`
  signal alone must never lead to `AUTO_BLOCK`.
- **A quarantined, disabled or unregistered sensor** may have stolen credentials or a wrong
  configuration (ADR-009). Its events must be recorded but must not lead to a block (NFR-09,
  FR-04).
- **New sensor types** must be added with a parser and configuration only, without changing the
  pipeline (Section 25, NFR-04, QS-04). This is the live proof of the extensibility claim.
- **Explainability.** Whatever reduces a score must be visible in the breakdown (NFR-08, ADR-018).

## Considered Alternatives
1. **Equal weight for all sensors.**
   - Pros: no extra concept; simplest scoring.
   - Cons: a user who mistypes a password three times on the real server scores like a
     brute-force against a honeypot; NFR-03 cannot be met. Quarantine would need a separate
     "ignore" switch.
2. **A separate pipeline for secondary sensors**, whose result is combined with the honeypot
   pipeline's result. *Raised by the team lead during this decision (2026-10-27).*
   - Pros: secondary sources could get their own rules where a single factor is too blunt. The
     best example is a successful login on the real server after many failures: a stronger
     signal than most honeypot events, which a factor of 0.5 halves like any other `auth_log`
     event.
   - Cons: the main scenario of Section 25 (the same IP on `auth_log` *and* on a honeypot) needs
     a third step that merges two results for one IP, and the per-IP lock and "one open item
     per IP" rule (Section 13.4) have to span both pipelines. Every new secondary source type
     changes engine code, which breaks the "no pipeline code changes" claim of Section 25 and
     QS-04. The scoring, its tests (`tests/security/test_authlog_never_blocks.py`) and Sections
     13.3, 25 and QS-03 would have to be rewritten in week 5.
3. **One pipeline, one multiplicative confidence factor per source** (this decision).
   - Pros: one line per sensor type in `policy.yaml`, hot-reloaded (ADR-011); quarantine is the
     same mechanism with factor 0; the factor is in the breakdown, so the reduction is explained.
   - Cons: one number per source type cannot express source-specific meaning (the example under
     alternative 2).

## Decision
Alternative 3, because it meets NFR-03 and NFR-09 with one mechanism, keeps new sensor types a
configuration change, and its blunt spot (source-specific meaning) is not needed for the lab
scenarios.

Rules (as implemented in `normalize/normalizer.py` and `score/strategies/weighted.py`):

- `policy.yaml > scoring.source_confidence` maps `sensor_type` to a factor in `[0, 1]`:
  `honeypot_ssh: 1.0`, `honeypot_http: 1.0`, `auth_log: 0.5`, and a mandatory `default: 0.5` for
  sensor types the policy does not know yet. `PolicyConfig` rejects a table without `default` or
  with a value outside `[0, 1]`.
- The factor is **0** for a sensor that is `QUARANTINED`, `DISABLED` or `REJECTED`, and for a
  sensor the registry does not know (treated as quarantined). Decision rule 2 turns factor 0 into
  `MONITOR` with reason `sensor_not_active` before any threshold is looked at (Section 13.4).
- The sensor type comes from the registry, not from the event (Rule 14), so a sensor cannot raise
  its own factor by claiming another type.
- The factor multiplies the whole score, after the repeat-offender bonus:
  `total = min(100, round((raw + bonus) × source_confidence))` (Section 13.3), and it is stored in
  the breakdown (`source_confidence`, ADR-018).

What this guarantees, with the current policy:

| IP seen only by | Bound by construction | Highest with today's `event_scores` |
|---|---|---|
| `auth_log` (0.5) | `(100 + 10) × 0.5` = **55** | `auth_log` produces only `login_failed` (≤ 50): `(0.40×50 + 0.35×100 + 0.25×100 + 10) × 0.5` = **45** |
| a quarantined sensor (0) | **0**, and rule 2 → `MONITOR` | — |

Both stay below `auto_block_threshold` (80), so the `auth_log` signal alone never blocks
(NFR-03) and at most reaches the approval queue (`approval_threshold` 50, QS-03). Together with
honeypot events the IP can still be blocked: the scenario of Section 25.

## Consequences
- Positive:
  - NFR-03 and NFR-09 hold through one mechanism, visible in every breakdown.
  - A new sensor type works at once with the `default` factor and is tuned with one line in
    `policy.yaml` (QS-04).
  - Quarantine needs no special path in the scoring.
- Negative / accepted trade-off:
  - **Source-specific meaning is lost.** A successful login on the real server after many
    failures is halved like every other `auth_log` event. Accepted for the prototype: the lab has
    no such scenario, and the honeypots carry the primary signal.
  - **The factor of the triggering event applies to the whole score.** The windows count events
    from all sources, but the factor is the one of the sensor whose event is being scored. If an
    `auth_log` event arrives for an IP the honeypots already know, that evaluation is halved;
    the next honeypot event is scored at full weight again. Rules 4 and 5 (active block, pending
    approval) keep existing items in place, so this only delays, never undoes, a decision.
  - **The NFR-03 guarantee depends on the thresholds.** It holds only while
    `auto_block_threshold` is above `(100 + repeat_offender_bonus) ×` the largest factor of a
    non-honeypot source (rounded half up). `PolicyConfig` rejects a policy that breaks this, so a
    hot reload cannot silently disable NFR-03 (added 2026-10-29; the bound in the table was
    first given as 50, without the bonus).
- Affected quality attributes: correctness / false positives (+), security against rogue sensors
  (+), modifiability (+), detection of attacks seen only by secondary sources (−).
- Condition for revisiting the decision: a secondary source needs rules of its own (for example a
  successful login after failures on a real server), or a second kind of secondary sensor is
  added. First step then: source-specific `event_scores` in `policy.yaml` within the same
  pipeline; a separate pipeline (alternative 2) only if that is not enough.

Decided by the team lead on 2026-10-27; no decision meeting was held. Alternative 2 was raised by
the team lead and set aside for the reasons above. Team members can raise objections on
the PR, and an objection is recorded here.
