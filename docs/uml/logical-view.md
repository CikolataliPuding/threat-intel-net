# Logical view: class, activity and indicator state diagrams

Detail for PROJECT_SPEC Section 7.3 (logical view of the 4+1 model) and Sections 24.1 and 24.3.
Mermaid source; GitHub renders it. The diagrams follow the code in `engine/threatnet_engine/`
as of #108 and #109; parts that are specified but not built yet are marked **planned** with the
PR or issue that brings them. The physical and development views are in
[`component-and-deployment.md`](component-and-deployment.md), the containers in
[`c4-context-and-containers.md`](c4-context-and-containers.md).

Owner: Role 1 (team lead). Update this file in the same PR as any change to a class, protocol or
state named here.

## Class diagram: engine core

The engine is a modular monolith (ADR-008): one process, stages behind fixed interfaces. The
`Normalizer` is the entry stage. It turns a `RawEvent` into a `NormalizedEvent` and creates the
`PipelineContext`; every later stage is a `Filter` on that context. All I/O of the normalizer
goes through five ports (protocols), implemented today by Redis classes (`state/redis_store.py`)
and in tests by fakes (`tests/unit/engine_fakes.py`). Persisting, publishing and acking are done
by `Engine` in `main.py`, after the pipeline ("I/O at the edges", ADR-008); the spec's
`Persister` and `Publisher` stages are this code.

```mermaid
classDiagram
    direction LR

    class Engine {
        +settings: Settings
        +topology: Topology
        +handle(message) async
        +run() async
        +watch_policy() async
        +current_policy() PolicyConfig
    }
    class PolicyStore {
        +current: LoadedPolicy
        +reload_if_changed() ReloadResult
        +reload() ReloadResult
    }
    class LoadedPolicy {
        +config: PolicyConfig
        +raw: dict
        +version: int
    }

    class Normalizer {
        +normalize(raw: RawEvent, amqp_user_id) PipelineContext | None
    }
    class EventRejected {
        <<exception>>
        +reason: str
        +security_alert: bool
    }

    class SensorRegistry {
        <<protocol>>
        +lookup(sensor_id) SensorRecord | None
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
        +snapshot(ip) IndicatorSnapshot | None
    }

    class PipelineContext {
        +event: NormalizedEvent
        +window: WindowSnapshot
        +policy: PolicyConfig
        +indicator: IndicatorSnapshot | None
        +enrichment: EnrichmentResult | None
        +breakdown: ScoreBreakdown | None
        +decision: Decision | None
        +notes: list
    }
    class Filter {
        <<protocol>>
        +name: str
        +process(ctx) PipelineContext | None
    }
    class Pipeline {
        +run(ctx) PipelineContext | None
    }

    class Enricher {
        <<planned>>
    }
    class Scorer
    class ScoringStrategy {
        <<protocol>>
        +name: str
        +score(ctx) ScoreBreakdown
    }
    class WeightedScoringStrategy {
        +name: weighted_v1
    }
    class DecisionMaker {
        +process(ctx) PipelineContext | None
    }

    Engine --> PolicyStore
    PolicyStore --> LoadedPolicy
    Engine --> Normalizer
    Engine --> Pipeline
    Normalizer ..> EventRejected : raises
    Normalizer ..> PipelineContext : creates
    Normalizer --> SensorRegistry
    Normalizer --> ProcessedEvents
    Normalizer --> DynamicWhitelist
    Normalizer --> WindowStore
    Normalizer --> IndicatorStore
    Pipeline o-- Filter
    Filter <|.. Enricher
    Filter <|.. Scorer
    Filter <|.. DecisionMaker
    Scorer --> ScoringStrategy
    ScoringStrategy <|.. WeightedScoringStrategy
```

Port implementations (`state/redis_store.py`; the key patterns are `sensor:{id}`, `processed:{event_id}`, `whitelist:dynamic`, `win:events:{ip}` / `win:sensors:{ip}` and `indicator:{ip}`, Sections 12.3 and 13.1). Two of them are **interim** until the
PostgreSQL persistence of #87: `RedisProcessedEvents` stands in for the UNIQUE `events.event_id`
and `RedisIndicatorStore` for the `indicators` row.

```mermaid
classDiagram
    direction LR
    class SensorRegistry {
        <<protocol>>
    }
    class ProcessedEvents {
        <<protocol>>
    }
    class DynamicWhitelist {
        <<protocol>>
    }
    class WindowStore {
        <<protocol>>
    }
    class IndicatorStore {
        <<protocol>>
    }

    class RedisSensorRegistry {
        hash sensor:id
    }
    class RedisProcessedEvents {
        key processed:event_id, interim
        +mark(event_id)
    }
    class RedisDynamicWhitelist {
        set whitelist:dynamic
    }
    class RedisWindowStore {
        sorted sets win:events:ip, win:sensors:ip
    }
    class RedisIndicatorStore {
        hash indicator:ip, interim
        +record(decision)
    }

    SensorRegistry <|.. RedisSensorRegistry
    ProcessedEvents <|.. RedisProcessedEvents
    DynamicWhitelist <|.. RedisDynamicWhitelist
    WindowStore <|.. RedisWindowStore
    IndicatorStore <|.. RedisIndicatorStore
```

Planned plug-in points that follow the same pattern (Section 34, rule 3), drawn in Section 24.1:
`ThreatIntelAdapter` with the AbuseIPDB, VirusTotal, GeoIP and mock adapters behind the
`Enricher` (ADR-006, #88), and `FirewallAdapter` with the ipset and dry-run adapters in the
action agent (ADR-020, #89). Selecting the strategy with `SCORING_STRATEGY` (Section 17.1) is not
wired yet; `main.py` builds `weighted_v1` directly.

| Element | Responsibility | Spec |
|---|---|---|
| `Engine` | Consumes `raw-events`, runs normalizer and pipeline, records, publishes, acks; policy polling and `config.reload`; graceful shutdown | §13.5, §17.3, §18.4, §21 |
| `PolicyStore` | Loads and validates `policy.yaml` (`PolicyConfig`), keeps the old policy on an invalid or stale file, atomic swap | §17.3, ADR-011 |
| `Normalizer` | `user_id` check, canonical IP and `ip_class`, UTC and clock skew, dedupe, whitelist, registry zone and status, `source_confidence`, sliding windows | §13.1, ADR-017 |
| `PipelineContext` | Everything known about one event; the policy is fixed when the event enters | §13, §17.3 |
| `Scorer` / `ScoringStrategy` | Breakdown and total (`weighted_v1`) | §13.3, ADR-018 |
| `DecisionMaker` | Ordered decision rules, TTL, "no new decision" for an open item | §13.4, ADR-004, ADR-005, ADR-010 |

## Activity diagram: one message in the engine

`Engine.handle` for one message from `raw-events`. Write first, then publish, ack last
(Section 13.5). A message that can never succeed is rejected without requeue and goes to the
DLQ at once; any other failure is nacked and redelivered, and the quorum queue moves it to the
DLQ after three deliveries (Section 11).

```mermaid
flowchart TD
    start([message from raw-events]) --> val{valid RawEvent?}
    val -- no --> dlq1[reject, no requeue<br/>→ raw-events.dlq]
    val -- yes --> uid{user_id = sensor_id?}
    uid -- no --> alert1[security alert<br/>event_rejected / user_id_mismatch] --> dlq2[reject, no requeue]
    uid -- yes --> chk{valid IP and<br/>timestamp within clock skew?}
    chk -- no --> alert2[alert event_rejected] --> dlq2
    chk -- yes --> dup{event_id already<br/>processed?}
    dup -- yes --> ack0[ack, nothing else]
    dup -- no --> norm[whitelist · registry zone and status ·<br/>source_confidence · sliding windows ·<br/>indicator snapshot]
    norm --> enr[Enricher<br/><i>planned #88</i>]
    enr --> score[Scorer: breakdown and total]
    score --> dec{DecisionMaker:<br/>new decision?}
    dec -- "no (open alert, active block,<br/>pending below 80)" --> mark
    dec -- yes --> rec[record decision<br/>indicator state, block expiry]
    rec --> pub[publish Decision to decisions]
    pub --> out{outcome}
    out -- AUTO_BLOCK --> cmd[BlockCommand to actions]
    out -- ALERT --> al[Alert to alerts]
    out -- other --> mark
    cmd --> mark
    al --> mark
    mark[mark event_id processed] --> ack([ack])

    norm -. any unexpected error .-> nack[nack, requeue<br/>DLQ after 3 deliveries]
    score -. any unexpected error .-> nack
    rec -. any unexpected error .-> nack
    pub -. any unexpected error .-> nack
```

Two engine instances run this at the same time (ADR-012). Once persistence moves to PostgreSQL
(#87), the decision and the record run in one transaction holding the IP's row lock (Section
13.4), so two events of one IP on different instances cannot both produce a decision.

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
    BLOCKED --> BLOCK_FAILED: gateway error after 3 retries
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
| PENDING_APPROVAL → MONITORING (timeout) | engine periodic job, one instance | §12.3, §13.4 |
| BLOCKED → BLOCK_FAILED, BLOCK_FAILED → BLOCKED, BLOCKED → EXPIRED | action agent | §14, §21 |
