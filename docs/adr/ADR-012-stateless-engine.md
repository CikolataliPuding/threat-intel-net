# ADR-012: Stateless engine, two instances, competing consumers

- **Status:** Accepted (2026-10-22, team lead)
- **Date:** 2026-10-18
- **Decision owner:** Infrastructure and sensors (Role 2)
- **Related requirements:** NFR-02, NFR-06, NFR-12

## Context
The analysis engine runs the whole pipeline (Normalizer → Enricher → Scorer → DecisionMaker →
Persister → Publisher, Section 13) as a modular monolith (ADR-008). Events reach it through the
durable `raw-events` queue with manual ack (ADR-002, ADR-003); the reasons for the asynchronous
model and the broker choice are not repeated here. This ADR decides how many engine processes
run and where their state lives. The choice is constrained by:

- **Uninterrupted change.** NFR-06 / QS-06 require zero event loss and zero processing
  interruption while the engine is updated under attack: at every moment at least one engine
  instance must be consuming. Section 18.3 rolls the engine out one instance at a time and waits
  for each to pass its health check (`/health` = ready, bound to the queue).
- **Engine outages.** NFR-02 / QS-02 require zero event loss while the engine is down for
  5 minutes. Section 21 distinguishes "one instance crashed" (the other takes over) from "both
  instances down" (events accumulate in the queue).
- **Peak load.** NFR-12 / QS-12 require 200 events/s sustained and a peak of 1000 events/s for
  60 s without loss (Section 23); the queue buffers the peak, and the engine must drain it
  afterwards.
- **Docker Compose.** Compose recreates all replicas of one service at once, so replicas of a
  single service cannot be rolled one by one. Section 18.3 therefore defines two separate
  services, `engine-a` and `engine-b`, told apart by `ENGINE_INSTANCE_ID` (Section 17.1).
- **Shared counters.** Scoring depends on per-IP sliding windows (Section 13.1, step 7), external
  quotas are shared across the system (ADR-006), and decisions depend on the indicator's history
  (Section 13.4). Whatever runs more than one engine process must see the same values.

## Considered Alternatives
1. **Single instance with in-memory state** — one engine process keeps window counters,
   reputation cache, rate-limit tokens and breaker state in its own memory.
   - Pros: simplest to build and reason about; fastest, because no state access crosses the
     network; no coordination between processes.
   - Cons: processing stops during every update and every crash; the queue holds the events
     (ADR-002) but nothing consumes them, so the "zero processing interruption" part of
     NFR-06 / QS-06 cannot be met; the in-memory counters, cache and quota state are lost on
     every restart, so the first scores after a restart are computed on empty windows and the
     quota is spent again; the single process is the only path through the pipeline
     (Section 27.4: "single point of failure").
2. **Two stateless instances with competing consumers** — `engine-a` and `engine-b` consume the
   same `raw-events` queue (Section 18.2, principle 4); all state that must survive a process or
   be shared lives outside the engine.
   - Pros: one instance can be replaced or can crash while the other keeps consuming; any
     instance can process any event.
   - Cons: every state access goes to Redis or PostgreSQL; the instances share those stores;
     the same message may be processed by both (see Consequences).

## Decision
Alternative 2, because it is the only one in which an engine update or a single engine crash
does not stop processing (NFR-06, Section 21).

**Where the durable and shared state lives** (Sections 7.2, 15):

| Store | State |
|---|---|
| PostgreSQL | Events, indicators, enrichments, decisions, approvals, actions, sensors, audit log, `config_versions` (Section 15) |
| Redis | Reputation cache `ti:{provider}:{ip}`, token buckets `rl:{provider}`, sliding window counters `win:events:{ip}` / `win:sensors:{ip}`, circuit breaker state, cached sensor status `sensor:{id}:status` (Sections 12.3, 13.1, 13.2; ADR-006) |
| RabbitMQ | Messages not yet acked (ADR-002, ADR-003) |

**What an instance holds in memory** is only what can be rebuilt from the stores above or from
configuration when the instance starts:

- Its copy of the current policy, loaded from `policy.yaml`, validated and swapped atomically on
  a file change or a `config.reload` fanout message, which reaches every instance (Sections 11,
  17.3). A new instance loads the same file at start-up.
- Its connections to RabbitMQ, Redis and PostgreSQL.
- The messages it has received but not yet acked (at most `prefetch_count=20`, Section 11). They
  are not lost if the instance dies: unacked messages stay in the queue (ADR-002).

**Shutdown and takeover** follow Section 18.4 and the delivery rules of ADR-002 / ADR-003. On
`SIGTERM` an instance stops consuming, finishes, writes and acks its in-flight messages within
20 s, then exits; messages not finished in time stay unacked and RabbitMQ redelivers them to the
other instance. `make engine-rollout` (Section 18.3) starts the second instance's replacement
only after the first one is healthy again, so one instance is always consuming.

## Consequences
- Positive:
  - Rolling updates without a processing interruption (NFR-06, QS-06): one instance consumes
    while the other is replaced.
  - A single instance crash does not stop processing; the other instance takes over and the
    crashed one restarts automatically (Section 21). With both down, events wait in the queue
    (NFR-02, QS-02).
  - A restarted instance starts with the same windows, cache, quotas and breaker states the
    other instance sees; nothing has to be rebuilt in memory.
  - Two consumers share the drain work after a peak (NFR-12, QS-12).
- Negative / accepted trade-off:
  - **Duplicates.** A message redelivered after a shutdown timeout or a crash may be processed a
    second time by the other instance. This is handled by idempotency: `event_id` and
    `command_id` are UNIQUE and a repeated message is silently acked (Section 11; Section 34,
    Rule 7; Section 13.1, step 4).
  - **Shared dependencies.** Redis and PostgreSQL become common dependencies of both
    instances, so their failure affects both at once. Without Redis the engine runs in degraded
    mode: no cache and no rate limiter, external calls stopped, sliding windows computed from
    PostgreSQL, sensor status read from the database (Section 21). Without PostgreSQL the engine
    cannot write decisions, sends no ack and messages stay in the queue (Section 21). Both stores
    are single instances in the prototype (Section 18.5).
  - **No ordering between instances.** Two competing consumers process events of the same IP in
    parallel; the specification defines no ordering guarantee between them.
  - **Brief policy version difference.** Each instance holds its own policy copy, so during a
    reload one instance may still decide with the old version; Section 17.3 (rule 6) accepts this,
    and every decision records the `policy_version` it used.
  - **Network cost per state access.** Every window update, cache lookup and token read is a
    round trip to Redis instead of a memory access; it must stay inside the NFR-01 budget.
  - **Concurrent access, decided in #104 (spec 2.7).** A per-IP row lock on `indicators` makes
    the decision step and its write atomic across instances (Section 13.4); sliding-window members
    are `event_id` / `sensor_id`, so a redelivered event is not counted twice (Section 13.1,
    step 7); periodic jobs take a PostgreSQL advisory lock and use conditional updates, so each
    transition happens once (Section 12.3, "Periodic jobs"). The cost is a short wait when two
    events of the same IP arrive at the same moment.
- Affected quality attributes: availability during change (+, NFR-06), fault tolerance
  (+, NFR-02), capacity (+, NFR-12), performance (−, network round trips for state),
  availability (−, shared single-instance Redis and PostgreSQL), simplicity (−, two services and a
  rollout procedure).
- Dissenting view: none recorded. No decision meeting was held; the owner answered the review questions in writing on 2026-10-22 and the team lead accepted the decision (`docs/meetings/2026-10-22-adr-decisions.md`).
- Condition for revisiting the decision: QS-06 measures a processing interruption (a gap in the
  `threatnet_pipeline_stage_seconds` series) during `make engine-rollout`; or an inconsistency
  caused by concurrent access of the two instances to shared state is observed.
