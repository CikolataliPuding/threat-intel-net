# ADR-008: Modular monolith analysis engine

- **Status:** Accepted (2026-10-27, team lead)
- **Date:** 2026-10-27
- **Decision owner:** Team lead (Role 1)
- **Related requirements:** NFR-01, NFR-02, NFR-05, NFR-06, NFR-07, NFR-12, NFR-14; ADR-011,
  ADR-012 (Sections 7.2, 13, 18)

## Context
Every event goes through the same chain: normalization, enrichment, scoring, decision,
persistence and publishing (Section 13). The question is how many deployable units this chain
is split into. The forces:

- **Latency (NFR-01).** Detection→block must average under 10 s, p95 under 15 s, and that budget
  is shared with the sensor agent, the broker, the action agent and the gateway (Section 22.3).
- **No event loss and no interruption during change (NFR-02, NFR-06).** The engine is rolled out
  while under attack (Section 18.3); every extra deployable unit is one more thing to roll out
  without a gap.
- **Extensibility (NFR-05, Section 34 rule 3).** New intelligence sources, scoring strategies and
  firewalls must be added as new classes behind fixed interfaces, without touching the rest.
- **Correctness across instances.** The decision needs a consistent view of one IP (per-IP row
  lock, "one open item per IP", Section 13.4); state that lives in several services is harder to
  keep consistent.
- **Team and schedule.** Five students, twelve weeks, one machine (Section 6); the evaluation is
  about justified architecture, not about operating many services.
- **Independent scaling.** The stages do not cost the same: enrichment is bound by external API
  quotas and timeouts (Section 13.2), scoring and the decision are pure in-memory computation.

## Considered Alternatives
1. **One microservice per pipeline stage** (normalizer, enricher, scorer, decision, persister),
   connected by queues.
   - Pros: each stage scales and is deployed independently; a crash affects one stage; stage
     boundaries are enforced by the network.
   - Cons: at least four extra broker hops per event, each with publish confirm, persistence and
     ack, which eats into the NFR-01 budget; five services with their own health checks, users,
     queues and rolling updates (NFR-06 multiplied by five); the context of one event (window,
     indicator snapshot, policy version) has to be serialized between stages; the per-IP
     consistency of Section 13.4 has to be rebuilt as a distributed protocol; far more
     infrastructure than the team can build and test in the schedule.
2. **A stream-processing framework** (e.g. Faust or Kafka Streams with state stores).
   - Pros: windowing and partitioning by key (the IP) come built in.
   - Cons: requires Kafka, which ADR-003 rejected for RabbitMQ; adds a framework the team does not
     know; moves window state into the framework, which conflicts with the stateless engine of
     ADR-012 and the Redis windows of Section 13.1.
3. **A modular monolith: one process per engine instance, the stages as modules with fixed
   interfaces** (this decision).
   - Pros: one hop from the broker into the engine and one out; the whole context of an event stays
     in memory for its lifetime; one image, two instances, one rolling update (ADR-012); the
     per-IP lock is one database transaction.
   - Cons: the stages cannot be scaled separately; a bug in one module can crash the whole
     instance; module boundaries are a code discipline, not a network boundary.

## Decision
Alternative 3, because it keeps the latency and change-safety budget for what matters (the
broker, the action agent, the gateway) while the interfaces still give the extensibility a
microservice split would.

How the boundaries are kept inside one process (already the case in `engine/threatnet_engine/`):

- **Pipes and Filters.** Every stage is a `Filter` with `process(ctx) -> ctx | None` on one
  `PipelineContext` (`pipeline.py`); the pipeline only knows the protocol, not the stages.
- **Ports for every external system.** The normalizer depends on `SensorRegistry`,
  `ProcessedEvents`, `DynamicWhitelist`, `WindowStore` and `IndicatorStore` protocols; Redis
  (`state/redis_store.py`) and later PostgreSQL implement them. Tests replace them with fakes
  (`tests/unit/engine_fakes.py`, NFR-14).
- **Plug-in points as patterns** (Section 34 rule 3): scoring behind a strategy (`weighted_v1`),
  intelligence sources behind `ThreatIntelAdapter` (ADR-006), the firewall behind
  `FirewallAdapter` (in the action agent, a separate service on purpose: it is the only component
  that talks to the gateway, ADR-020).
- **Contracts in one place.** Data passed between stages and services is defined only in
  `shared/threatnet_shared/schemas.py` (Section 34 rule 2).
- **I/O at the edges.** `main.py` owns the broker; the stages do not publish or ack.
  Write first, then publish, ack last (Section 13.5).

What stays a separate service: the sensor agents (they run next to their honeypots, ADR-013), the
action agent (least privilege towards the gateway, ADR-020) and the panel (a different user and
failure domain, Section 16). The split follows trust and location, not pipeline stages.

## Consequences
- Positive:
  - One broker hop in and one out per event; QS-01 measures the engine as one stage
    (`threatnet_pipeline_stage_seconds` still breaks it down per stage, Section 22.4).
  - One image and two instances; the rolling update of Section 18.3 is two steps.
  - The per-IP consistency of Section 13.4 is one transaction with a row lock, not a protocol.
  - A new adapter or strategy is a new class plus a test (QS-05), the same as with services.
- Negative / accepted trade-off:
  - The stages cannot be scaled separately. Mitigation: enrichment never waits (rate limiter
    without waiting, circuit breaker, 3 s timeout, Section 13.2), so a slow provider costs at most
    the timeout, and both instances consume the same queue (ADR-012).
  - One failure domain per instance: a crashing module takes the instance down. Mitigation: two
    instances, manual ack and redelivery, so a crash loses no event (NFR-02, Section 21).
  - Module boundaries depend on discipline. Mitigation: the ports and protocols above, `mypy`
    in CI, and reviews against Section 34.
- Affected quality attributes: performance (+), availability during change (+), modifiability
  (+, through interfaces), scalability per stage (−), fault isolation (− inside an instance).
- Condition for revisiting the decision: one stage becomes the bottleneck on its own, for
  example enrichment at real volume (R-03, Section 27.5) or scoring with a much heavier
  strategy. Then that stage is the first to move into its own service behind a queue; the
  `Filter` and port interfaces are the seams to cut along.

Decided by the team lead on 2026-10-27; no decision meeting was held. Team members can raise
objections on the PR, and an objection is recorded here.
