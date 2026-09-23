# Distributed and Autonomous Threat Intelligence Network

An event-driven system that collects events from honeypot sensors, enriches them with external
threat intelligence, produces a confidence score, makes a tiered decision (automatic /
analyst-approved / monitor / alert) and applies time-limited blocks on the perimeter firewall.

## Documents
| Document | Content |
|---|---|
| `docs/PROJECT_PLAN.md` | Scope, schedule, risks |
| `docs/PROJECT_SPEC.md` | Technical specification — **single source of truth** |
| `docs/TEAM_LEAD_GUIDE.md` | Team management |
| `AGENTS.md` | Rules for AI coding agents (copy of the spec) |
| `docs/adr/` | Architecture decision records |
| `docs/backlog.md` | Out-of-scope / deferred ideas |
| `docs/ONBOARDING.md` | Joining the project, where things live, handover rules |
| `docs/meetings/` | Meeting notes (decisions, actions) |

## Quick start
```bash
cp .env.example .env     # fill in keys; .env is never committed
make install             # development dependencies (root + shared + engine)
make lint                # ruff, black, mypy
make test                # unit + contract tests
make up                  # start the whole system (as components are completed)
```

## Status
Skeleton. `TODO(spec: Section X)` markers in the code point to where the corresponding section
of the specification must be implemented. Ownership: `docs/PROJECT_SPEC.md` Section 33.
