# ADR-011: Policy is hot-reloaded, code is rolled out

- **Status:** Accepted (2026-10-22, team lead)
- **Date:** 2026-10-17
- **Decision owner:** Team lead (Role 1)
- **Related requirements:** FR-15, NFR-06, NFR-08; Section 17.3, Section 18; Rule 18 (Section 34)

## Context
The system has to change while it runs (NFR-06: zero event loss and zero processing interruption
while it evolves under attack). Two very different kinds of change arrive at very different rates:

- **Behaviour tuning, often.** Thresholds, weights, event scores, TTLs, zone rules, enrichment
  tiers and the static whitelist will be adjusted many times during lab tests, and a new sensor
  type can bring a new event type (`smb_access`, Section 18.1). Waiting for a rebuild for each of
  these slows tuning down and invites "temporary" hard-coded values (Rule 9).
- **New logic, rarely.** A new intelligence adapter or scoring strategy is code (NFR-05; Rule 3).
- **Traceability.** For every decision we must be able to answer "with which rules was this
  decided?" (NFR-08); a silently changed rule breaks that.
- **Safety.** The engine decides firewall rules. Anything that lets a file change the code a running
  engine executes is a remote-code-execution path into the most privileged decision point.
- **Two engine instances** (ADR-012) must not diverge for long, and neither may stop processing.

## Considered Alternatives
1. **Dynamic plugin loading** — the engine watches a directory and imports new or changed Python
   modules (adapters, strategies) at runtime.
   - Pros: new logic without any restart; one mechanism for everything.
   - Cons: code that bypassed CI (lint, mypy, tests, review) runs in production; a malformed module
     can crash or poison a running process; the two instances can run different code with no
     record of it; rollback means "delete a file and hope"; it is exactly the `eval`/runtime-plugin
     pattern Rule 18 forbids.
2. **Restart on every change** — all configuration in environment variables or files read at
   startup; any change restarts the engine.
   - Pros: simplest; the running process never changes under its own feet.
   - Cons: every threshold tweak is a deployment; with both instances restarted together processing
     stops (no loss thanks to the queue, ADR-002, but an interruption NFR-06 forbids); tuning in the
     lab becomes slow enough that people stop doing it.
3. **Split by kind: behaviour in a validated, hot-reloaded `policy.yaml`; code and secrets through a
   rolling update** (this decision).
   - Pros: tuning takes seconds and is versioned; code changes still go through CI and review;
     at least one engine instance is always consuming.
   - Cons: two mechanisms to explain; the policy schema must be kept in sync with the code that
     reads it; a short window in which the two instances use different policy versions.

## Decision
Alternative 3: configuration is hot, code is rolled — because it is the only option that makes
frequent tuning instant while never letting a file change what code runs.

| Kind of change | Lives in | How it takes effect |
|---|---|---|
| Thresholds, weights, event scores, TTL, zone rules, enrichment tiers, `whitelist_static` | `policy/policy.yaml` | Hot reload, no restart (Section 17.3) |
| Infrastructure and secrets (URLs, API keys, `ENABLED_PROVIDERS`, `SCORING_STRATEGY`) | `.env` | Rolling restart of the engine instances |
| New adapter, strategy, filter, bug fix | Engine code | CI → review → rolling update (`make engine-rollout`) |

**Hot reload rules** (Section 17.3):
- The engine polls the file's modification time every `POLICY_RELOAD_INTERVAL_S` (5 s); a
  `config.reload` fanout message (`make policy-reload`) triggers an immediate reload on all
  instances.
- The new file is validated with Pydantic. **Invalid → the old policy stays** and an alert is
  raised. A `version` that is not greater than the current one is rejected.
- The swap is atomic: an event in flight finishes with the policy it started with.
- Every loaded version is written to `config_versions` with its content and who loaded it; every
  decision carries `policy_version`.
- Only data is read. The policy can select among behaviours the code already has (e.g.
  `zone_rules: alert`), never name a module to import.

**Rolling update** (Sections 18.3–18.4): `engine-a` and `engine-b` are separate services and are
replaced one at a time, each only after the other passes its health check. On `SIGTERM` an
instance stops consuming, finishes and acks in-flight messages within 20 s, and leaves the rest
unacked for the other instance; idempotency prevents double processing (Rule 7).

## Consequences
- Positive:
  - Behaviour can be tuned in seconds during lab tests and the demo (QS-06: `policy.yaml` is
    updated under attack) without touching code or restarting anything.
  - "Which rules made this decision?" is always answerable from `policy_version` and
    `config_versions` (NFR-08).
  - No code reaches the engine without CI and review; no runtime import, `eval` or plugin download
    (Rule 18).
  - A broken policy file cannot take the system down: it is rejected and the last good policy keeps
    running.
- Negative / accepted trade-off:
  - **Brief version skew:** the two instances may decide with different policy versions for up to
    one polling interval. Accepted because each decision records the version it used.
  - **`policy.yaml` is powerful:** one edit changes what gets blocked. Mitigated by CODEOWNERS
    (lead approval for `policy/`), the version check, and `config_versions.loaded_by`.
  - **The schema of `policy.yaml` is a contract** between the file and the engine; a new key needs
    a code change first (rolled out), then the file change.
  - **Not everything is hot:** switching `SCORING_STRATEGY` or `ENABLED_PROVIDERS` needs a rolling
    restart. Accepted: these select code, so they follow the code path.
  - Broker, database and Redis upgrades still need downtime (Section 18.5).
- Affected quality attributes: availability during change (+, NFR-06), modifiability (+),
  traceability (+), security (+, no runtime code loading), simplicity (−, two mechanisms).
- Dissenting view: none recorded. No decision meeting was held; the owner answered the review questions in writing on 2026-10-22 and the team lead accepted the decision (`docs/meetings/2026-10-22-adr-decisions.md`).
- Condition for revisiting the decision: per-customer policies (the MSSP scenario) need a
  configuration service instead of one file, or QS-06 shows the polling interval or the version skew
  causing wrong decisions.
