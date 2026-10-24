# Decision record 2026-10-22 — ADR acceptance (written review, no meeting)

A decision that is not written here (or in an ADR) was not made.

- **Present:** no meeting was held. The decision review planned for 2026-10-21 was replaced by
  written preparation.
- **Written answers to the review questions** (submitted to the team lead on 2026-10-22):
  - Umut Zaif: ADR-005, ADR-006, ADR-014, ADR-020
  - Selameddin Tirit: ADR-002, ADR-019, ADR-020
  - Berkay (Role 5): ADR-013
- **Decided by:** team lead (TEAM_LEAD_GUIDE Section 4: without a meeting or agreement, the lead
  decides and records it).
- **Board:** milestone M2 · W3-4 Architecture design (due 2026-10-25)

## Decisions

| # | Decision | Outcome | Basis | Card |
|---|---|---|---|---|
| 1 | ADR-001 distributed sensors, central analysis | Accepted | Lead's own ADR | #14 |
| 2 | ADR-002 event-driven asynchronous communication | Accepted | Owner's written answers | #15 |
| 3 | ADR-003 RabbitMQ as message broker | Accepted | ADR content, owner's answers on ADR-002 | #16 |
| 4 | ADR-004 three-tier decision policy, thresholds 80/50 | Accepted; Section 36 threshold item closed (keep, re-evaluate after QS-01/QS-03) | Lead's own ADR | #17 |
| 5 | ADR-005 TTL and escalating blocks | Accepted | Owner's written answers | #23 |
| 6 | ADR-006 tiered enrichment | Accepted | Owner's written answers | #24 |
| 7 | ADR-009 sensor self-registration and quarantine | Accepted | ADR content; open point decided in #104 | #18 |
| 8 | ADR-010 zone-dependent action | Accepted | Lead's own ADR | #19 |
| 9 | ADR-011 hot policy, rolled code | Accepted | Lead's own ADR | #20 |
| 10 | ADR-012 stateless engine, two instances | Accepted | ADR content; open points decided in #104 | #21 |
| 11 | ADR-014 audit log hash chain | Accepted | Owner's written answers | #27 |
| 12 | ADR-018 `total` and `repeat_offender_bonus` in the breakdown | Accepted (option 1); `total == score` enforced in the `Decision` schema; Section 10.4 example corrected to 89 | Lead's own ADR | #31 |
| 13 | ADR-019 gateway container | **Stays Proposed** — its own condition (re-run of Option A on Linux or macOS) is not met yet | — | #6 |
| 14 | ADR-020 action agent → gateway channel | **Stays Proposed** — the four Role 2 review points on #96 are not in the ADR yet | Written answers from both owners agree with the points | #96 |
| 15 | ADR-007 STIX export | **Stays Proposed** — scope note (format only, exporter to backlog) not applied yet | — | #94 |
| 16 | ADR-013 normalization at the edge | **Not yet in a PR** — the ADR is on a branch without common history with `main` | Owner's written explanation is complete | #22 |

No dissenting view was raised; each accepted ADR records that no meeting was held.

## Actions (who, what, by when)

| Who | What | Card | Due |
|---|---|---|---|
| Team lead | This PR: statuses, ADR-018 validator and test, spec 2.8 | #14 #15 #16 #17 #18 #19 #20 #21 #23 #24 #27 #31 | 2026-10-23 |
| Umut | Apply the four Role 2 points to ADR-020 (#96) and the scope note to ADR-007 (#94), status fix in STRIDE (#97) | #96 #94 #97 | 2026-10-25 |
| Berkay | Recreate the ADR-013 branch from `main` and open a PR; open a PR for `feat/role5-honeypot-tasks`; options for #9 in the issue | #22 #9 #42 #43 | 2026-10-25 |
| Someone with Linux or macOS | Re-run ADR-019 Option A checks A1–A8, add the result to `gateway/lab/TEST_LOG.md` | #6 | 2026-11-01 |
| Ethem | Options for ADR-015 (React vs HTMX) | #28 | 2026-10-29 |

## Notes

- The written answers showed that the owners can explain their decisions (alternatives, chosen
  option, accepted cost) — the purpose of the planned meeting.
- PR #102 was merged without a second reviewer; Section 30.1 requires one. From now on the lead's
  PRs wait for an approval as well.
