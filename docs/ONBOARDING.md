# Onboarding and Continuity

How to join the project, and how to hand work over so nothing depends on one person.

## Where things live

| What | Where | Rule |
|---|---|---|
| Requirements and design | `docs/PROJECT_SPEC.md` | Single source of truth. Copies elsewhere (chat tools, AI project folders) follow it |
| Scope and schedule | `docs/PROJECT_PLAN.md` | Out-of-scope ideas go to `docs/backlog.md` |
| Decisions | `docs/adr/` | A choice between alternatives is not made until its ADR is merged |
| Meeting outcomes | `docs/meetings/` | Use `TEMPLATE.md`; decisions, who, what, by when |
| Work items | GitHub Project "Threat Intel Net - 12 Weeks" | Every PR closes a card |
| Secrets | Each member's own `.env` (never committed) | Never paste keys into chat; generate your own `PASSWORD_HMAC_KEY` |

## First day

1. Read spec Sections 1, 3, 4, 33, 34 and the section of your area (reading guide at the top of the spec).
2. `cp .env.example .env`, then `make install && make lint && make test`.
3. Comment on the "Every member: make install…" card with your result.
4. Filter the board by your role and pick a `Ready` card.

## Working rules

- Branches: `feat/<area>-<topic>`, `fix/…`, `docs/…`, `adr/ADR-0XX-…` (Section 30.1).
- Move your card: Ready → In progress → In review (PR open) → Done (merged). Use `Blocked` and say why in a comment.
- If CI on `main` is red, nobody starts new work until it is green.
- `shared/`, `policy/`, `docs/adr/` and `.github/` need the team lead's review (CODEOWNERS).

## Backups and handover

Every area has a **backup owner** (board field "Backup"). The backup reviews that area's PRs, so at least two people know every part of the code (Section 33).

Before you are away for more than a few days:

- Push your branch even if unfinished and open a draft PR.
- Comment on your card: current state, next step, open questions.
- Tell your backup owner.

## Release tags

- `v0.1`: first end-to-end flow (end of week 7). This is the fallback if the demo breaks.
- `v1.0`: final submission (week 12).
