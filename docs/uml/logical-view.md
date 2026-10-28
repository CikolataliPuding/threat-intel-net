# Logical view: class, activity and indicator state diagrams

Detail for PROJECT_SPEC Section 7.3 (logical view of the 4+1 model) and Sections 24.1 and 24.3.
Mermaid source; GitHub renders it. The diagrams show the **target design**, the system as it is
specified to be at the end of the project, not a snapshot of the code. Which parts are built is
listed once, in the [status table](#implementation-status) at the end, so the diagrams do not
change every time a PR lands. The physical and development views are in
[`component-and-deployment.md`](component-and-deployment.md), the containers in
[`c4-context-and-containers.md`](c4-context-and-containers.md).

Owner: Role 1 (team lead). Update the diagrams when the design changes (an ADR, a new interface
or state); update the status table when a part is built.

## Class diagram: analysis engine

The engine is a modular monolith (ADR-008): one process, stages behind fixed interfaces. The
`Normalizer` is the entry stage. It turns a `RawEvent` into a `NormalizedEvent` and creates the
`PipelineContext`; every later stage is a `Filter` on that context. The stages do no I/O of their
own: they use ports (protocols), and the message handler persists, publishes and acks after the
pipeline ("I/O at the edges", ADR-008).

```mermaid
classDiagram
    direction LR

    class MessageHandler {
        +handle(message)
    }
    class PolicyStore {
        +current() PolicyConfig
        +reload()
    }
    class Normalizer {
        +normalize(raw, amqp_user_id) PipelineContext
    }
    class PipelineContext {
        +event: NormalizedEvent
        +window: WindowSnapshot
        +policy: PolicyConfig
        +indicator: IndicatorSnapshot
        +enrichment: EnrichmentResult
        +breakdown: ScoreBreakdown
        +decision: Decision
    }
    class Filter {
        <<protocol>>
        +process(ctx) PipelineContext
    }
    class Pipeline {
        +run(ctx) PipelineContext
    }
    class Enricher
    class Scorer
    class DecisionMaker
    class Persister {
        +write(ctx) one transaction, IP row lock
    }
    class Publisher {
        +publish(decision, command, alert)
    }

    MessageHandler --> PolicyStore
    MessageHandler --> Normalizer
    MessageHandler --> Pipeline
    MessageHandler --> Persister
    MessageHandler --> Publisher
    Normalizer ..> PipelineContext : creates
    Pipeline o-- Filter
    Filter <|.. Enricher
    Filter <|.. Scorer
    Filter <|.. DecisionMaker

    class ThreatIntelAdapter {
        <<abstract>>
        +name
        +cache_ttl_seconds
        +lookup(ip) ProviderResult
    }
    class AdapterFactory {
        +build_adapters(settings) list
    }
    ThreatIntelAdapter <|-- AbuseIPDBAdapter
    ThreatIntelAdapter <|-- VirusTotalAdapter
    ThreatIntelAdapter <|-- GeoIPAdapter
    ThreatIntelAdapter <|-- MockAdapter
    AdapterFactory ..> ThreatIntelAdapter : creates
    Enricher o-- ThreatIntelAdapter
    Enricher --> ReputationCache
    Enricher --> RateLimiter
    Enricher --> CircuitBreaker

    class ScoringStrategy {
        <<protocol>>
        +name
        +score(ctx) ScoreBreakdown
    }
    Scorer --> ScoringStrategy
    ScoringStrategy <|.. WeightedScoringStrategy
```

The normalizer's ports and what stands behind them in the target design (Sections 12.3, 13.1,
15 and 21). In Redis degraded mode the PostgreSQL side takes over (Section 21).

```mermaid
classDiagram
    direction LR
    class Normalizer
    class SensorRegistry {
        <<protocol>>
        +lookup(sensor_id) SensorRecord
    }
    class ProcessedEvents {
        <<protocol>>
        +is_processed(event_id) bool
    }
    class DynamicWhitelist {
        <<protocol>>
        +contains(ip) bool
    }
    class WindowStore {
        <<protocol>>
        +add(ip, event_id, sensor_id, event_type, ts) WindowSnapshot
    }
    class IndicatorStore {
        <<protocol>>
        +snapshot(ip) IndicatorSnapshot
    }
    Normalizer --> SensorRegistry
    Normalizer --> ProcessedEvents
    Normalizer --> DynamicWhitelist
    Normalizer --> WindowStore
    Normalizer --> IndicatorStore

    SensorRegistry <|.. SensorStatusCache : Redis, write-through
    SensorStatusCache --> SensorsTable : PostgreSQL
    ProcessedEvents <|.. EventsTable : UNIQUE event_id
    DynamicWhitelist <|.. WhitelistSet : Redis, from the panel
    WindowStore <|.. SlidingWindows : Redis sorted sets
    IndicatorStore <|.. IndicatorsTable : PostgreSQL row
```

Around the pipeline, the engine also runs the sensor registry and the periodic jobs. Every
periodic job runs on both instances but works on one per run (`pg_try_advisory_lock`,
Section 12.3).

```mermaid
classDiagram
    direction LR
    class HeartbeatHandler {
        +on_heartbeat(heartbeat)
    }
    class PeriodicJob {
        <<abstract>>
        +lock_key
        +run_once()
    }
    PeriodicJob <|-- OfflineCheck : every 30 s
    PeriodicJob <|-- ApprovalTimeout : 240 min, no escalation
    PeriodicJob <|-- RetentionCleanup : daily
    HeartbeatHandler --> SensorsTable
    HeartbeatHandler --> SensorStatusCache
    OfflineCheck --> SensorsTable
```

## Class diagram: action agent

The only component that talks to the gateway (ADR-020). Commands are objects with `execute` and
`undo` (Command pattern); the firewall is behind an adapter, with a dry-run variant for tests.

```mermaid
classDiagram
    direction LR
    class ActionAgent {
        +on_command(message)
    }
    class Command {
        <<interface>>
        +execute()
        +undo()
    }
    Command <|.. BlockCommand
    Command <|.. UnblockCommand
    class FirewallAdapter {
        <<interface>>
        +block(ip, ttl)
        +unblock(ip)
        +health() boot_id, rules_loaded
    }
    FirewallAdapter <|.. IpsetFirewallAdapter : HTTP to the gateway receiver
    FirewallAdapter <|.. DryRunFirewallAdapter
    ActionAgent ..> Command : builds
    BlockCommand --> FirewallAdapter
    UnblockCommand --> FirewallAdapter
    ActionAgent --> WhitelistCheck : again, defense in depth
    ActionAgent --> ExpirySweep : BLOCKED to EXPIRED
    ActionAgent --> GatewayReconciler : new boot_id, re-apply remaining TTL
```

| Element | Responsibility | Spec |
|---|---|---|
| `MessageHandler` | Consumes `raw-events`; normalizer, pipeline, persist, publish, ack; invalid → DLQ, failure → redelivery | §11, §13.5, §21 |
| `PolicyStore` | Validated `policy.yaml`, hot reload, old policy kept on error, atomic swap | §17.3, ADR-011 |
| `Normalizer` | `user_id` check, canonical IP, UTC and clock skew, dedupe, whitelist, registry zone and status, `source_confidence`, sliding windows | §13.1, ADR-017 |
| `Enricher` | Tier 0 skip, internal and GeoIP, AbuseIPDB, VirusTotal only in the ambiguous band; cache, rate limiter, circuit breaker | §13.2, ADR-006 |
| `Scorer` / `ScoringStrategy` | Breakdown and total (`weighted_v1`) | §13.3, ADR-018 |
| `DecisionMaker` | Ordered rules, TTL, no new decision for an open item | §13.4, ADR-004, ADR-005, ADR-010 |
| `Persister` | Event, enrichment, decision and audit row in one transaction with the IP's row lock | §13.4, §13.5, ADR-014 |
| `Publisher` | Decision to `decisions`, `BlockCommand` to `actions`, alert to `alerts`, publisher confirms | §11, §13.5 |
| `ActionAgent` | Whitelist re-check, commands, retries, `BLOCK_FAILED`, expiry sweep, re-apply after a gateway restart | §14, §21, ADR-020 |

## Activity diagram: one event through the engine

One message from `raw-events`. Write first, then publish, ack last (Section 13.5). A message that
can never succeed is rejected without requeue and goes to the DLQ at once; any other failure is
nacked and redelivered, and the quorum queue moves it to the DLQ after three deliveries
(Section 11).

```mermaid
flowchart TD
    start([message from raw-events]) --> val{valid RawEvent?}
    val -- no --> dlq1[reject, no requeue<br/>→ raw-events.dlq]
    val -- yes --> uid{user_id = sensor_id?}
    uid -- no --> alert1[security alert<br/>user_id_mismatch] --> dlq2[reject, no requeue]
    uid -- yes --> chk{valid IP and<br/>timestamp within clock skew?}
    chk -- no --> alert2[alert event_rejected] --> dlq2
    chk -- yes --> dup{event_id already<br/>processed?}
    dup -- yes --> ack0[ack, nothing else]
    dup -- no --> norm[whitelist · registry zone and status ·<br/>source_confidence · sliding windows]
    norm --> tier{only connection /<br/>http_probe in the window?}
    tier -- yes --> internal[internal sources and GeoIP only]
    tier -- no --> ext[cache → rate limiter → AbuseIPDB<br/>VirusTotal only if 20 ≤ AbuseIPDB ≤ 79<br/>circuit breaker, 3 s timeout]
    internal --> score
    ext --> score[Scorer: breakdown and total]
    score --> tx[begin transaction<br/>lock the IP's indicator row]
    tx --> dec{DecisionMaker:<br/>new decision?}
    dec -- "no: open alert, active block,<br/>pending below 80" --> upd[update score]
    dec -- yes --> write[write event, enrichment,<br/>decision, audit row]
    upd --> commit[commit]
    write --> commit
    commit --> pub{new decision?}
    pub -- no --> ack
    pub -- yes --> d[publish Decision to decisions]
    d --> out{outcome}
    out -- AUTO_BLOCK --> cmd[BlockCommand to actions]
    out -- ALERT --> al[Alert to alerts]
    out -- other --> ack
    cmd --> ack
    al --> ack
    ack([ack])

    norm -. unexpected error .-> nack[nack, requeue<br/>DLQ after 3 deliveries]
    ext -. "provider fails: no error,<br/>completeness partial, or none if<br/>no reputation provider answered" .-> score
    tx -. database unreachable .-> nack
    d -. no publisher confirm .-> nack
```

A provider failure is not an error for the pipeline: the provider reports `rate_limited`,
`circuit_open` or `error` and the score is computed from the rest (NFR-07): `completeness` is `partial`, or `none` if no reputation provider answered, and then reputation is left out of the score and the remaining weights are renormalized (Section 13.3). A database outage
means no ack: the message waits in the queue (Section 21, backpressure). After a nack the
redelivered event finds its `event_id` already written only if the commit happened; otherwise it
is processed again from the start, and the idempotent windows count it once (Section 13.1).

## State diagram: threat indicator

The states are the `IndicatorState` values of Section 15. **DETECTED, ENRICHED and SCORED are
transient:** an event is normalized, enriched, scored and decided in one pass, and the indicator
is written only with the outcome. They are kept in the enum (schemas are additive only, Section
18.2) and drawn here as the inside of one processing step; no committed row ever holds them.

```mermaid
stateDiagram-v2
    [*] --> Processing: first event of the IP
    state Processing {
        direction LR
        DETECTED --> ENRICHED
        ENRICHED --> SCORED
    }
    note right of Processing
        transient, one pass,
        never committed
    end note

    Processing --> MONITORING: score < 50, whitelisted or sensor not active
    Processing --> PENDING_APPROVAL: dmz, 50 ≤ score < 80
    Processing --> BLOCKED: dmz, score ≥ 80
    Processing --> ALERTED: internal zone

    PENDING_APPROVAL --> PENDING_APPROVAL: new event, score < 80 (score updated only)
    PENDING_APPROVAL --> BLOCKED: analyst approval or score ≥ 80
    PENDING_APPROVAL --> MONITORING: analyst rejection or timeout (no escalation, #10)

    ALERTED --> ALERTED: new event (score updated only)
    ALERTED --> MONITORING: analyst closed the alert

    BLOCKED --> BLOCKED: new event (score updated only)
    BLOCKED --> BLOCK_FAILED: gateway error, after 3 retries (5xx, 503, transport) or at once (4xx)
    BLOCK_FAILED --> BLOCKED: manual retry
    BLOCKED --> EXPIRED: TTL ended
    BLOCKED --> MONITORING: manual unblock

    MONITORING --> Processing: new event
    EXPIRED --> Processing: new event
```

The self-transitions are the "one open item per IP" rule (Section 13.4, rules 3 to 5): an open
alert, an active block or a pending approval below the auto-block threshold produces no new
decision, only a new score. Who makes each transition:

| Transition | Made by | Spec |
|---|---|---|
| Processing → outcome, self-transitions, PENDING_APPROVAL → BLOCKED (score) | engine, `DecisionMaker` | §13.4 |
| PENDING_APPROVAL → BLOCKED / MONITORING (analyst), ALERTED → MONITORING, BLOCKED → MONITORING | panel | §16, UC-03, UC-04, UC-11 |
| PENDING_APPROVAL → MONITORING (timeout) | engine, `ApprovalTimeout` job | §12.3, §13.4 |
| BLOCKED → BLOCK_FAILED, BLOCK_FAILED → BLOCKED, BLOCKED → EXPIRED | action agent | §14, §21 |

## Implementation status

The only part of this file that follows the code. Updated when a part is built.

| Part | Status (2026-10-27) |
|---|---|
| `MessageHandler`, `PolicyStore`, `Normalizer`, `Pipeline`, `Scorer` + `weighted_v1`, `DecisionMaker` | Built (#108, #109) |
| Ports | Built as protocols; Redis implementations for registry, whitelist and windows. Two interim Redis stand-ins until #87: processed events (instead of the `events` table) and the indicator (instead of the `indicators` row, without the row lock) |
| `Persister` | Interim: the indicator state is written to Redis, no transaction (#87) |
| `Publisher` | Built in the message handler (decision, `BlockCommand`, alert, publisher confirms) |
| `Enricher`, adapters, cache, rate limiter, circuit breaker | Draft #88 |
| `HeartbeatHandler`, `OfflineCheck` | #46 (Role 2) |
| `ApprovalTimeout`, `RetentionCleanup` | `ApprovalTimeout` not started; `RetentionCleanup` draft #90 |
| Action agent | Draft #89 |
| `SCORING_STRATEGY` selection (Section 17.1) | Not wired; `weighted_v1` is built directly |
