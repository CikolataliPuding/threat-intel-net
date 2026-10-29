# ADR-014: Audit log as INSERT-only table with a hash chain

- **Status:** Accepted (2026-10-22, team lead)
- **Date:** 2026-10-05
- **Decision owner:** Enrichment, data and security (Role 3)
- **Related requirements:** FR-14, NFR-08; threat T-07 (Section 19)

## Context
Every automatic block, analyst approval, manual unblock, whitelist change, sensor approval and
policy load must be recorded in a way that answers "who did what, when, and why" (FR-14,
NFR-08). A security system that writes firewall rules is itself a target: an attacker who gets
into the panel or the database (T-06, T-07) wants to remove the trace of what they did
(repudiation). The audit log must therefore resist modification by the applications that write
it, and any modification that does happen must be detectable.

Constraints: one PostgreSQL instance (Section 18.5), several writers (two engine instances, the
action agent, the panel), no budget for external services, and a course timeline.

## Considered Alternatives
1. **Ordinary table** — the applications insert rows like any other table. Con: any service with
   the usual read/write role can `UPDATE` or `DELETE` rows silently; nothing reveals a change.
2. **External WORM storage** (object storage with object lock, a SIEM, a remote syslog with
   append-only retention) — strongest guarantee: even a database superuser cannot rewrite
   history. Con: an extra external system to run and secure in the lab; writes leave the
   management network; queries for the panel need a second store; out of proportion for the
   prototype.
3. **INSERT-only permission + hash chain in PostgreSQL** (this decision) — application roles may
   only `INSERT` and `SELECT`; each row stores `prev_hash` and
   `hash = SHA-256(prev_hash ‖ canonical row content)`; a verifier walks the chain.

## Decision
Alternative 3, because it makes changes by application roles impossible and changes by anyone
else detectable, with no new infrastructure.

- **Permissions:** `engine_rw`, `panel_rw` and `action_rw` have `INSERT, SELECT` on `audit_log`
  only (Section 15); `PUBLIC` has nothing. A trigger additionally rejects `UPDATE`, `DELETE` and
  `TRUNCATE` for every role, so a mistake in a future grant does not open the table.
- **Hash:** `hash = SHA-256(prev_hash + canonical_json({ts, actor, action, target, payload}))`.
  Canonical JSON = sorted keys, no whitespace, UTF-8, `ts` in UTC ISO-8601 with microseconds.
  The first row uses `prev_hash = "0" × 64`. `id` (identity column) gives the order.
- **Serialisation:** writers take `pg_advisory_xact_lock(<audit key>)` in the same transaction,
  read the last hash, compute and insert. The chain stays linear with several writers; the lock
  is held for one insert only.
- **Same transaction as the business change:** the audit row is written in the transaction that
  writes the decision/action (Section 13.5, "write first"), so there is no action without an
  audit row and no audit row without an action.
- **Verification:** `make audit-verify` (`tools/verify_audit_chain.py`) and the panel's
  `GET /api/audit/verify` (`admin`) walk the chain in `id` order and report the first broken row:
  a changed row (hash mismatch), or a deleted, inserted or reordered row (`prev_hash` does not
  match the previous row's hash). Gaps in `id` alone are not reported: a rolled-back transaction
  also consumes an identity value.

## Consequences
- Positive: T-07 is mitigated without new infrastructure; tampering by an application or by a
  stolen application credential is impossible; tampering by a superuser is detectable; the
  verifier is cheap and can run in CI-like checks before the demo.
- Negative / accepted trade-off:
  - **A superuser can rewrite the whole chain** (recompute every hash from the tampered row
    onward). Detection then needs an anchor outside the database. Accepted for the prototype;
    mitigation if needed: publish the latest hash periodically (e.g. into the weekly status issue)
    so a rewritten chain no longer matches the published anchor.
  - **Writes are serialised** by the advisory lock. At the lab rate (< 10 events/s, audit rows
    only for decisions and actions) this is negligible; at the Section 23 design target it must be
    measured (QS-12).
  - **Retention:** rows cannot be deleted by the applications; the 1-year archive in Section 20.3
    must be done by an administrator who disables the trigger and records the last archived hash
    as the new genesis. Not implemented in the prototype (see issue #11).
  - Canonical JSON must stay stable; changing it breaks verification of old rows, so it is part
    of this ADR and covered by a unit test with a fixed expected hash.
- Affected quality attributes: security/non-repudiation (+), traceability (+), write throughput
  (−, minor), operability (−, archiving needs manual steps).
- Dissenting view: none recorded. No decision meeting was held; the owner answered the review questions in writing on 2026-10-22 and the team lead accepted the decision (`docs/meetings/2026-10-22-adr-decisions.md`).
- Condition for revisiting the decision: a real deployment with compliance requirements
  (then add alternative 2 as a second copy), or measured lock contention above the QS-12 target.
