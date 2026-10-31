# PROJECT_SPEC — Distributed and Autonomous Threat Intelligence Network

> **Who is this document for?** It is the single source of truth for the project team and the AI coding agents the team uses.
> For scope, goals and schedule see `PROJECT_PLAN.md`. This document describes **what** will be built at the requirements level and **how** it will be built at the design level.
>
> **For AI agents:** This file can also be copied to the repository root as `AGENTS.md` / `CLAUDE.md`. Before writing code, read [Section 34 — Rules for AI Agents](#34-rules-for-ai-agents).

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-09-22 | Initial technical specification |
| 2.0 | 2026-09-22 | Stakeholders, numbered requirements, use cases, C4, sensor zones and lifecycle, hot configuration and uninterrupted evolution, STRIDE threat model, data protection, failure modes, observability, capacity, ATAM, traceability matrix, test strategy, development process, demo scenario, alternative products |
| 2.1 | 2026-09-23 | Section 20.2 short-password rule and empty HMAC key; Section 8 `tools/` contents; Section 36 new open decisions |
| 2.2 | 2026-09-23 | English translation (section numbers unchanged); document files renamed to `PROJECT_PLAN.md` and `TEAM_LEAD_GUIDE.md` |
| 2.3 | 2026-10-05 | Section 9 idempotent unblock (`-exist`); Section 13.2 `mock_reputation.json` location; Section 21 gateway restart row; Section 22.3 `decided_at` = `Decision.created_at`; Section 36 two decisions closed |
| 2.4 | 2026-10-05 | Section 33 five-person team: Role 5 (honeypots, their parsers, `auth_log`, security tests); ADR-013 owner Role 5 |
| 2.5 | 2026-10-05 | Section 8 `tools/gen_json_schema.py`; Section 28 contract test for schemas; Section 30.3 `make schemas` |
| 2.6 | 2026-10-17 | Section 7.1–7.2 link to the rendered C4 diagrams (`docs/uml/c4-context-and-containers.md`) |
| 2.7 | 2026-10-18 | Two engine instances (#104): per-IP row lock in the decision step (13.4), idempotent sliding windows (13.1), single-runner periodic jobs (12.3, 13.4, 20.3), write-through sensor status cache (12.3), conditional `block_count` (14) |
| 2.8 | 2026-10-22 | ADR-018 accepted: Section 10.4 breakdown has `repeat_offender_bonus` and `total`, example corrected (89); Section 36: thresholds and ADR-018 closed; Section 35.1 adds ADR-018 |
| 2.9 | 2026-10-23 | Engine core: Section 17.2 `normalization.max_clock_skew_seconds`; policy validated by `PolicyConfig` in `shared/schemas.py`; Section 28 unit test for policy loading |
| 2.10 | 2026-10-23 | Section 13.4: one open item per IP — an open alert or a pending approval below the auto-block threshold produces no new decision; ADR-004 and ADR-010 amended |
| 2.11 | 2026-10-24 | First end-to-end run: Section 11 work queues are quorum queues (`x-delivery-limit`); Section 13.1 window member format; Section 17.1 broker admin, lab sensor password, `RAW_EVENTS_MAX_LENGTH`, `ENGINE_DEDUP_TTL_S`; Sections 8 and 30.3 lab scripts and targets |
| 2.12 | 2026-10-24 | Section 10.1 HTTP honeypot event mapping; Section 17.1 HTTP honeypot variables; Section 21 sensor parser row; Section 28 FR-01 test; Section 28 tests for `auth_log`, QS-10, QS-11; Sections 20.2, 26 and 36: plaintext password in the sensor-local log decided (#43); ADR-013 accepted |
| 2.13 | 2026-10-26 | M3 decisions: approval timeout kept (#10, Section 13.4); retention periods kept, audit archive manual (#11, Section 20.3); Prometheus and Grafana mandatory (#12, Sections 6, 7.2, 22.4); replay IP source (#13, Sections 13.2, 31); ADR-007 and ADR-020 accepted: Section 14 gateway channel and retry rule, Section 17.1 `GATEWAY_*` variables |
| 2.14 | 2026-10-27 | ADR-008 and ADR-017 accepted; Section 7.3 logical view links `docs/uml/logical-view.md`; Section 24.1 class diagram corrected (Normalizer as entry stage, ports, `ScoringStrategy` protocol); Section 24.3 indicator states: DETECTED, ENRICHED and SCORED are transient, self-transitions for one open item per IP; Section 36 internal honeypot decided (#9) |
| 2.15 | 2026-10-28 | Section 7.3 links the component and deployment diagrams (`docs/uml/component-and-deployment.md`); Section 9: sensor agents on `mgmt_net` only, `dmz_net` holds honeypots and the gateway (#110) |
| 2.16 | 2026-10-28 | Section 24.3: `BLOCK_FAILED` after 3 retries or at once on `4xx` (ADR-020); logical view: `completeness` is `none` when no reputation provider answered (review of #113) |
| 2.17 | 2026-10-30 | Sections 7.3 and 24.2 link the enrichment and automatic block sequence diagrams (`docs/uml/sequence-enrichment-and-block.md`, #36) |
| 2.18 | 2026-10-28 | Sections 29 and 30.4: integration and security tests run on every PR against disposable PostgreSQL, Redis and RabbitMQ services in CI (`TEST_*` variables); Section 28: `tests/integration/test_engine_broker.py` for NFR-08, NFR-09 and FR-05 |
| 2.20 | 2026-10-29 | Section 13.3: an `auth_log`-only IP scores at most 55 (the repeat-offender bonus is inside the factor); Section 17.3: `PolicyConfig` rejects a policy in which a secondary source alone could reach `auto_block_threshold` (NFR-03, ADR-017) |
| 2.21 | 2026-10-31 | Sections 7.3 and 24.4 link the sensor state diagram (`docs/uml/sensor-state.md`, #35) |
| 2.22 | 2026-10-31 | Sensor lifecycle decisions from the review of #121 and #120: Sections 10.6, 12.1, 12.3 (events of an `OFFLINE` sensor, `REJECTED` credentials, metadata change outside `ACTIVE`, approved zone, audit rows, recovery), Section 16 (source states of the sensor actions), Section 21 (agent buffer drop order and drain), Sections 22.4–22.5 (`threatnet_agent_dropped_events_total`, loss alert, `sensor_registered` / `sensor_recovered`), Section 24.4 (new transitions); Section 11 and 17.1: the `raw-events` limit is a broker policy (ADR-016); ADR-009 amended |
| 2.23 | 2026-10-31 | ADR-015 accepted: Sections 6 and 7.2 panel frontend = HTMX + server-rendered HTML; Section 36 frontend decision closed |

### How to read this document

| Reader | Read first |
|---|---|
| Course instructor / evaluator | 3, 4, 7, 27, 28, 35 |
| Team lead / architect | 3, 4, 13, 17, 18, 27, 28 |
| Infrastructure and sensors | 9, 11, 12, 18, 21, 22 |
| Enrichment and data | 10, 13.2, 15, 19, 20, 21 |
| Panel, testing and demo | 5, 16, 26, 29, 31 |
| AI coding agent | 34 → relevant component section → 10 (schemas) → 29 (tests) |

## Contents

1. The Project in One Paragraph · 2. Glossary · 3. Stakeholders and Concerns · 4. Requirements · 5. Use Cases · 6. Technology Stack · 7. Architectural Views (C4 and 4+1) · 8. Repository Structure · 9. Network, Deployment and Sensor Zones · 10. Data Contracts · 11. Messaging · 12. Sensor Lifecycle · 13. Analysis Pipeline · 14. Action Agent · 15. Database Schema · 16. Panel · 17. Configuration Reference · 18. Evolution and Uninterrupted Change · 19. System Security (STRIDE) · 20. Data Protection and Retention · 21. Failure Modes · 22. Observability · 23. Capacity Assumptions · 24. Diagrams · 25. Optional `auth_log` Sensor · 26. Quality Scenarios and Measurement · 27. ATAM Analysis · 28. Traceability Matrix · 29. Test Strategy · 30. Development Process · 31. Demo Scenario · 32. Comparison with Alternative Solutions · 33. Team Roles · 34. Rules for AI Agents · 35. ADR Template and List · 36. Open Decisions

---

## 1. The Project in One Paragraph

Honeypot sensors (fake SSH/HTTP services) deployed in a lab network capture attacker interactions and publish them to RabbitMQ in a standard event format. The central analysis engine passes these events through a **Normalization → Enrichment → Scoring → Decision** pipeline. In the enrichment step, IP addresses are looked up in external threat intelligence sources (AbuseIPDB, VirusTotal) and the results are cached in Redis. The scoring step produces a confidence score between 0 and 100. Based on the score, the decision step automatically blocks the IP (time-limited), sends it for analyst approval, or only monitors it. Blocking is enforced with an `ipset`/`iptables` rule on the perimeter gateway. Analysts watch everything live from a web panel and intervene. Every decision is written to the audit log together with its rationale. Sensors register themselves via heartbeat and new sensors start in quarantine; detections from sensors in the internal network produce a high-priority alert instead of a block. Policy is hot-reloaded and the engine is updated with rolling updates, so the system can be extended without taking it down for maintenance.

---

## 2. Glossary

| Term | Meaning |
|---|---|
| Sensor | Any event-producing source. Primary: honeypot. Secondary (optional): a real server's authentication log |
| Honeypot | A decoy service that legitimate users are not expected to access. Every interaction is suspicious |
| Event | A single observation produced by a sensor (connection, failed login, command, file download...) |
| Indicator (IoC) | The threat entity events are aggregated on. In this project: the **source IP address** |
| Enrichment | Adding external/internal context to an indicator (reputation, country, ISP, previous sightings) |
| Confidence score | 0–100, the confidence that the indicator is malicious |
| Decision | The path chosen based on the score: `AUTO_BLOCK`, `PENDING_APPROVAL`, `MONITOR` |
| TTL | The validity period of a block; when it expires the block is lifted automatically |
| Whitelist | IP/CIDR list that is never blocked. The static part is managed only in `policy.yaml`, the dynamic part from the panel |
| Zone | The sensor's location in the network: `dmz` or `internal`. Determines decision behavior |
| Heartbeat | The "I'm alive" message a sensor sends every 30 s; used for registration and health tracking |
| Quarantine | The state in which a new sensor, or one whose metadata changed, has no effect on scoring until an administrator approves it |
| `ALERT` | High-priority alert decision produced for internal-zone detections instead of a block |
| Policy version | The version number of `policy.yaml`; every decision carries the version it was made with |
| Rolling update | Updating engine instances one at a time; at least one is always running |

---

## 3. Stakeholders and Concerns

Following ISO/IEC/IEEE 42010: each stakeholder's concern, the quality attribute that addresses it, and the architectural element.

| Stakeholder | Role | Main concerns | Addressing quality attributes | Architectural response |
|---|---|---|---|---|
| CISO / IT manager | Economic buyer | After-hours protection, cost, reportable risk | Performance, availability | Automatic tiered decision (ADR-004), detection→block metric (Section 22) |
| SOC analyst | End user | Alert fatigue, trusting automation, fast response | Traceability, correctness, usability | Score breakdown, approval queue, one-click unblock (Section 16) |
| Network / system administrator | Operator | Rules written to the firewall from outside, reversibility, not blocking own infrastructure | Correctness, security | Whitelist (static + dynamic), TTL (ADR-005), dry-run adapter, defense in depth (Section 14) |
| Sensor / security engineer | Sensor administrator | Adding a new sensor without stopping the system, sensor health | Modifiability, availability during change | Sensor registry and quarantine (ADR-009), normalization at the edge (ADR-013), stateless engine (ADR-012) |
| Compliance / KVKK (Turkish Personal Data Protection Law) officer | Auditor | Personal data, retention periods, access | Privacy, auditability | Password masking, retention policy (Section 20), immutable audit log (ADR-014) |
| Development team and AI agents | Developer | Understandability, testability, clear contracts | Testability, modifiability | Shared schemas (Section 10), agent rules (Section 34), test strategy (Section 29) |
| Course instructor | Evaluator | Justified decisions, explicit trade-offs | — | ADR set (Section 35), ATAM (Section 27), traceability matrix (Section 28) |
| MSSP (future) | Potential buyer | Multi-customer management, cross-customer intelligence sharing | Scalability, multi-tenancy | Out of scope; future work |

---

## 4. Requirements

Priorities use the MoSCoW method: **M**ust, **S**hould, **C**ould, **W**on't (not in this version).

### 4.1 Functional Requirements

| No | Requirement | Priority |
|---|---|---|
| FR-01 | Honeypot sensors must capture SSH and HTTP interactions and produce `RawEvent`s | M |
| FR-02 | The sensor agent must publish events to the message broker; if the broker is unreachable it must buffer events on local disk and send them later | M |
| FR-03 | Sensors must register themselves with periodic heartbeats; the system must recognize sensors automatically | M |
| FR-04 | A sensor seen for the first time must start in quarantine; its events must not affect scoring until an administrator approves it | M |
| FR-05 | Events must be validated, normalized and deduplicated | M |
| FR-06 | Public IPs must be enriched with external intelligence sources; private IPs must never be sent out | M |
| FR-07 | External intelligence calls must be protected by a cache, a rate limiter and a circuit breaker | M |
| FR-08 | A 0–100 confidence score and a component breakdown must be computed for every indicator | M |
| FR-09 | An `AUTO_BLOCK`, `PENDING_APPROVAL`, `ALERT` or `MONITOR` decision must be made based on score and sensor zone | M |
| FR-10 | Whitelisted addresses must never be blocked under any condition | M |
| FR-11 | Blocks must be time-limited (TTL); the duration must increase for repeat offenders | M |
| FR-12 | Analysts must be able to approve/reject pending decisions and add or remove manual blocks | M |
| FR-13 | The panel must provide a live event stream, indicator detail and system health | M |
| FR-14 | All decisions and actions must be written to an immutable audit log | M |
| FR-15 | Policy configuration must be loadable without restarting the system | S |
| FR-16 | Honeypot detections in the internal zone must produce a high-priority alert instead of a block | S |
| FR-17 | An "offline" alert must be raised for a sensor whose heartbeat stops | S |
| FR-18 | A replay demo mode must exist to show real API integration | S |
| FR-19 | A real server's authentication log can be added as a secondary sensor (`auth_log`) | C |
| FR-20 | Isolation of internal network machines | W |
| FR-21 | Multi-tenant structure | W |
| FR-22 | Machine-learning-based scoring | W |

### 4.2 Non-Functional Requirements

| No | Quality attribute | Requirement | Measurement (Section 26) |
|---|---|---|---|
| NFR-01 | Performance | Detection→block time mean < 10 s, p95 < 15 s | QS-01 |
| NFR-02 | Fault tolerance | Zero event loss when the analysis engine is down for 5 min | QS-02 |
| NFR-03 | Correctness | Zero blocks for whitelisted addresses; never `AUTO_BLOCK` on an `auth_log` signal alone | QS-03 |
| NFR-04 | Scalability | The number of sensors can go from 3 to 10 without code changes | QS-04 |
| NFR-05 | Extensibility | A new intelligence source can be added with only a new adapter class | QS-05 |
| NFR-06 | Availability during change | Zero event loss and zero processing interruption while adding a new sensor type and updating the engine under attack | QS-06 |
| NFR-07 | External dependency resilience | The pipeline must not stop when an external intelligence service fails | QS-07 |
| NFR-08 | Traceability | Every block decision must be traceable back from action to event | QS-08 |
| NFR-09 | Security | Events from an unauthorized or quarantined sensor must not lead to a block decision | QS-09 |
| NFR-10 | Security | A single `connection` event or bad reputation alone must not be enough to block an IP (against spoofing and reputation poisoning) | QS-10 |
| NFR-11 | Privacy | Captured passwords must never be stored in plaintext anywhere | QS-11 |
| NFR-12 | Capacity | 200 events/s sustained and a peak of 1000 events/s for 60 s must be processed without loss | QS-12 |
| NFR-13 | Usability | An analyst must reach the rationale of a decision in at most 2 clicks | User test |
| NFR-14 | Testability | All external dependencies must be mockable; unit test coverage ≥ 70% in core modules | CI report |

---

## 5. Use Cases

**Actors:** Attacker (indirect; does not use the system, triggers it), Sensor, SOC Analyst, Administrator (admin), External Intelligence Service, Firewall, Scheduler (TTL and timeouts).

| No | Use case | Primary actor | Related FR |
|---|---|---|---|
| UC-01 | Record an attack interaction | Sensor | FR-01, 02, 05 |
| UC-02 | Automatically block a threat | Sensor (trigger) | FR-06–11 |
| UC-03 | Evaluate a pending decision | Analyst | FR-12 |
| UC-04 | Manually block / unblock | Analyst | FR-12 |
| UC-05 | Inspect indicator history and decision rationale | Analyst | FR-13, 14 |
| UC-06 | Manage the whitelist | Administrator | FR-10 |
| UC-07 | Add and approve a new sensor | Administrator | FR-03, 04 |
| UC-08 | Update the policy configuration | Administrator | FR-15 |
| UC-09 | Block expiry | Scheduler | FR-11 |
| UC-10 | Monitor system and sensor health | Analyst | FR-13, 17 |
| UC-11 | Respond to an internal-network detection | Analyst | FR-16 |

### UC-02: Automatically block a threat

- **Precondition:** The sensor is `ACTIVE`; the action agent and the gateway are running.
- **Trigger:** An event from a sensor pushes the indicator's score above the high threshold.
- **Main flow:**
  1. The sensor captures the event; the agent publishes it as a `RawEvent`.
  2. The engine normalizes the event and takes the zone and status from the sensor registry.
  3. The engine enriches the IP (cache → internal sources → AbuseIPDB → VirusTotal if needed).
  4. The engine computes the score; score ≥ 80 and zone `dmz`.
  5. The engine records the decision with its breakdown and publishes a `BlockCommand`.
  6. The action agent checks the whitelist again and adds the IP to `ipset` with a TTL.
  7. The panel shows the block in the live stream; the audit log is written.
- **Alternative flows:**
  - 3a. External service unreachable → `completeness=partial`, score computed from the remaining components.
  - 4a. Score 50–79 → continue with UC-03.
  - 4b. Zone `internal` → `ALERT` is produced, continue with UC-11.
  - 6a. IP is whitelisted → action `skipped_whitelisted`, warning to the administrator (means there is a bug in the engine).
  - 6b. `ipset` command fails → 3 retries, then `failed` and an alert.
- **Postcondition:** IP blocked, `indicators.state = BLOCKED`, audit log chain complete.

### UC-03: Evaluate a pending decision

- **Precondition:** At least one decision is in `PENDING_APPROVAL`; the analyst is logged in.
- **Main flow:**
  1. The analyst opens the approval queue; decisions are listed by score.
  2. The analyst opens a decision and sees the score breakdown, event timeline and enrichment results.
  3. The analyst clicks "Approve"; the system produces a `BlockCommand` with `actor=analyst:<name>`.
  4. The block is applied, the audit log is written.
- **Alternative flows:**
  - 3a. The analyst rejects → indicator `MONITORING`, a rejection reason is mandatory.
  - 3b. While the analyst is deciding, new events push the score to ≥ 80 → the system blocks automatically, the approval screen shows "already blocked".
  - 3c. The decision stays unanswered for 4 hours → drops to `MONITORING` and is marked "timed out".
- **Postcondition:** Decision `approved` / `rejected` / `expired`.

### UC-07: Add and approve a new sensor

- **Precondition:** The administrator is logged in.
- **Main flow:**
  1. The administrator issues sensor-specific credentials with `make sensor-add NAME=ssh-04 TYPE=honeypot_ssh ZONE=dmz`.
  2. The sensor container is started with these credentials; no other component is restarted.
  3. The sensor sends its first heartbeat; the system registers it as `QUARANTINED` and a notification appears on the panel.
  4. The administrator reviews the sensor's metadata and first events on the panel and clicks "Approve".
  5. The sensor becomes `ACTIVE`; its subsequent events count toward scoring with full weight.
- **Alternative flows:**
  - 4a. The administrator rejects → sensor `REJECTED`, credentials revoked.
  - 3a. Heartbeat metadata differs from the registry (e.g. type changed) → sensor back to `QUARANTINED`.
- **Postcondition:** Sensor `ACTIVE` or `REJECTED`; the operation is in the audit log.

### UC-11: Respond to an internal-network detection

- **Trigger:** Contact with a honeypot in the `internal` zone.
- **Main flow:** The system produces an `ALERT` regardless of score and shows it at the top of the panel in red. The analyst identifies the source machine and starts the organization's incident response procedure (a step outside the system).
- **Note:** A block on the perimeter firewall has no effect on an attacker inside; internal isolation is out of scope (FR-20).

### Use case diagram (PlantUML source)

```plantuml
@startuml
left to right direction
actor "Sensor" as S
actor "SOC Analyst" as A
actor "Administrator" as Y
actor "External Intelligence" as TI
actor "Firewall" as FW
actor "Scheduler" as T
rectangle "Threat Intelligence Network" {
  usecase "UC-01 Record interaction" as U1
  usecase "UC-02 Automatic block" as U2
  usecase "UC-03 Evaluate pending decision" as U3
  usecase "UC-04 Manual block/unblock" as U4
  usecase "UC-05 Inspect rationale" as U5
  usecase "UC-06 Manage whitelist" as U6
  usecase "UC-07 Add/approve sensor" as U7
  usecase "UC-08 Update policy" as U8
  usecase "UC-09 Block expires" as U9
  usecase "UC-10 Monitor health" as U10
  usecase "UC-11 Respond to internal detection" as U11
}
S --> U1
U1 ..> U2 : <<include>>
U2 --> TI
U2 --> FW
A --> U3
A --> U4
A --> U5
A --> U10
A --> U11
U3 --> FW
U4 --> FW
Y --> U6
Y --> U7
Y --> U8
T --> U9
U9 --> FW
@enduml
```

---

## 6. Technology Stack

| Layer | Technology | Note |
|---|---|---|
| Language | Python 3.12 | All services; type hints mandatory |
| Data models | Pydantic v2 | Shared schemas in the `shared/` package |
| SSH honeypot | Cowrie | JSON log output (`cowrie.json`) is used |
| HTTP honeypot | Simple fake panel written with FastAPI | Fake `/admin`, `/wp-login.php`, `/.env` endpoints |
| Message broker | RabbitMQ 3.x | Durable queues, manual ack |
| Cache / rate limiting | Redis 7 | Reputation cache, token bucket, sliding window counters |
| Database | PostgreSQL 16 + SQLAlchemy 2 + Alembic | Events, indicators, decisions, audit log |
| Panel backend | FastAPI (REST + WebSocket) | |
| Panel frontend | HTMX + server-rendered HTML (Jinja2) | Decided: ADR-015 |
| Firewall | Linux `iptables` + `ipset` (gateway container) | `ipset`'s built-in timeout provides the TTL |
| Orchestration | Docker Compose | Whole system on one machine |
| Testing | pytest, pytest-asyncio, testcontainers (optional) | |
| Attack simulation | Nmap, Hydra, curl scripts | Only inside the lab network |
| Observability | Prometheus client library, Prometheus server and Grafana (mandatory, #12) | Section 22 |
| HTTP client / mock | httpx, respx | External API mocks in tests |
| Code quality | ruff, black, mypy, gitleaks | Mandatory in CI |
| UML | PlantUML, Mermaid | `docs/uml/` |

---

## 7. Architectural Views (C4 and 4+1)

### 7.1 C4 Level 1 — System Context

> Rendered C4 Level 1 and Level 2 diagrams with element catalogues: [`docs/uml/c4-context-and-containers.md`](/docs/uml/c4-context-and-containers.md). The sketches below are the summary; the linked file is kept in sync with Sections 7, 9 and 11.

```mermaid
flowchart TB
    ATT[Attacker<br/>automated scanner, botnet, insider]
    AN[SOC Analyst]
    ADM[Administrator]
    SYS[[Distributed and Autonomous<br/>Threat Intelligence Network]]
    TI[External Threat Intelligence<br/>AbuseIPDB, VirusTotal]
    FW[Perimeter Firewall]
    NET[Organization Network<br/>real servers]

    ATT -- interacts with honeypots --> SYS
    ATT -. targets .-> NET
    SYS -- IP reputation lookup --> TI
    SYS -- block / unblock command --> FW
    FW -- protects --> NET
    AN -- monitors, approves, responds --> SYS
    ADM -- manages sensors, whitelist, policy --> SYS
```

### 7.2 C4 Level 2 — Containers

| Container | Technology | Responsibility | Stateful? |
|---|---|---|---|
| Honeypot (SSH) | Cowrie | Fake SSH/Telnet service | Own log |
| Honeypot (HTTP) | FastAPI | Fake admin panel and known vulnerable paths | No |
| Sensor Agent | Python | Log tailing, parsing, normalization (at the edge), publishing, local buffer, heartbeat | Local buffer |
| Message broker | RabbitMQ | Delivery of events, decisions, actions and heartbeats | Yes (queues) |
| Analysis Engine (×2) | Python | Normalization, enrichment, scoring, decision | **No** (all state in Redis/PostgreSQL) |
| Cache | Redis | Reputation cache, rate limiting, sliding windows, circuit breaker state | Yes (transient) |
| Database | PostgreSQL | Events, indicators, decisions, sensors, audit log | Yes (durable) |
| Action Agent | Python | Executing `BlockCommand`s, TTL tracking | No |
| Gateway | Linux + iptables/ipset | Perimeter firewall simulation | Yes (ipset) |
| Panel | FastAPI + HTMX | REST API, WebSocket, UI | No |
| Metrics collector | Prometheus + Grafana | Collecting metrics, dashboards | Yes |

### 7.3 4+1 View Mapping

| View | Question | Where in this document |
|---|---|---|
| Scenario (+1) | What is the system used for? | Section 5 use cases |
| Logical | What abstractions exist? | Section 24.1 class diagram, Sections 24.3–24.4 state diagrams; detailed [class, activity and indicator state diagrams](/docs/uml/logical-view.md) and [sensor state diagram](/docs/uml/sensor-state.md) (`docs/uml/`) |
| Process | Who talks to whom at runtime? | Section 24.2 sequence diagram, Section 11 messaging, Section 13 pipeline; detailed [enrichment and automatic block sequence diagrams](/docs/uml/sequence-enrichment-and-block.md) (`docs/uml/`) |
| Development | How is the code organized? | Section 8 repository structure, [component diagram](/docs/uml/component-and-deployment.md#component-diagram--development-view) (`docs/uml/`) |
| Physical | Where does it run? | Section 9 topology, [deployment diagram](/docs/uml/component-and-deployment.md#deployment-diagram--physical-view) (`docs/uml/`) |

### 7.4 Architectural Styles

- **Event-driven architecture:** Temporal and spatial decoupling between sensors and the engine.
- **Pipes and Filters:** The analysis pipeline.
- **Microkernel / plugin structure:** Adapters (intelligence, firewall), strategies (scoring), parsers (sensor).
- **Layered architecture:** Panel (API → service → repository).

---

## 8. Repository Structure

```
threat-intel-net/
├── AGENTS.md                  # Copy of this file (for AI agents)
├── Makefile                   # Section 30.3
├── docker-compose.yml
├── .env.example               # Variable names; values are never committed
├── .github/
│   ├── workflows/ci.yml       # lint, type check, tests, secret scan
│   └── CODEOWNERS             # shared/ and policy/ require lead approval
├── policy/
│   └── policy.yaml            # Section 17.2 — hot-reloaded
├── shared/
│   └── threatnet_shared/
│       ├── schemas.py         # RawEvent, NormalizedEvent, Heartbeat, EnrichmentResult, Decision, BlockCommand
│       ├── enums.py
│       ├── mq.py              # Publish/consume helpers, publisher confirms
│       ├── logging.py         # JSON logs + correlation IDs
│       └── json_schema/       # JSON Schema generated from Pydantic (contract tests)
├── sensors/
│   ├── cowrie/                # Cowrie configuration (believable hostname, banner)
│   ├── http-honeypot/
│   └── sensor-agent/
│       ├── parsers/           # cowrie_parser.py, http_parser.py, authlog_parser.py
│       ├── buffer.py          # Local disk buffer while the broker is unreachable
│       ├── heartbeat.py
│       └── masking.py         # Password masking / HMAC (Section 20)
├── engine/
│   └── threatnet_engine/
│       ├── main.py            # Graceful shutdown (SIGTERM), consumer setup
│       ├── pipeline.py
│       ├── config/            # policy.yaml loading, validation, hot reload
│       ├── registry/          # Sensor registry and heartbeat handling
│       ├── normalize/
│       ├── enrich/
│       │   ├── adapters/      # abuseipdb.py, virustotal.py, geoip.py, mock.py
│       │   ├── cache.py
│       │   ├── rate_limiter.py
│       │   └── circuit_breaker.py
│       ├── score/strategies/  # weighted.py
│       ├── decide/policy.py
│       ├── persistence/       # SQLAlchemy models, repositories, Alembic migrations
│       └── metrics.py         # Prometheus metrics
├── action-agent/
├── gateway/
├── panel/
│   ├── backend/
│   └── frontend/
├── tools/
│   ├── sensor_admin.py        # Issue/revoke sensor credentials
│   ├── policy_reload.py       # Publish a config.reload message (Section 17.3)
│   ├── verify_audit_chain.py  # Verify the audit log hash chain (ADR-014)
│   ├── gen_json_schema.py     # Generate shared/json_schema/ from schemas.py (`make schemas`)
│   ├── lab_setup.py           # Lab bootstrap: broker users, approved lab sensors (`make lab-setup`)
│   ├── watch_decisions.py     # Live decisions and alerts in the terminal until the panel exists
│   └── wait_healthy.sh        # Wait for health check during rolling updates (Section 18.3)
├── attack-sim/                # Scenario scripts (demo_bruteforce.py), load generator, latency test
├── ops/
│   ├── prometheus.yml
│   └── grafana/               # Provisioned datasource and quality-scenario dashboard (#12)
├── docs/
│   ├── adr/
│   ├── uml/
│   ├── security/              # Details of the STRIDE table
│   └── quality/               # Quality scenario measurement results
└── tests/
    ├── unit/
    ├── contract/
    ├── integration/
    ├── e2e/
    ├── security/
    └── fixtures/              # Sample cowrie.json lines, golden files
```

---

## 9. Network, Deployment and Sensor Zones

Three base Docker networks are used (the fourth, the internal network, is in Section 9.1):

| Network | Contents | Purpose |
|---|---|---|
| `attacker_net` | Attacker containers, gateway | Simulated "internet" |
| `dmz_net` | Honeypots, gateway | The zone where sensors live |
| `mgmt_net` | RabbitMQ, engine, Redis, PostgreSQL, panel, action-agent, sensor agents, gateway | Management plane; the attacker cannot reach it |

Traffic from attacker containers to the DMZ is **routed through the gateway container** (with `ip route` in the attacker container; requires the `NET_ADMIN` capability). On the gateway:

```bash
ipset create threatnet_block hash:ip timeout 0
iptables -I FORWARD -m set --match-set threatnet_block src -j DROP
# Block (TTL = 3600 s):
ipset add threatnet_block 172.30.0.15 timeout 3600 -exist
# Unblock (-exist keeps it idempotent, Section 14):
ipset del threatnet_block 172.30.0.15 -exist
```

> **Known technical risk:** Routing traffic through a gateway container in Docker can take time to set up initially. If you get stuck, the fallback plan is to apply the rules to the `DOCKER-USER` chain on the host. This change must be recorded with an ADR.
### 9.1 Sensor Zones

A fourth network is added to the lab topology:

| Network | Contents | Purpose |
|---|---|---|
| `internal_net` | Internal honeypot (`ssh-int-01`), "insider" attacker container, simulated user machine | Organization's internal network; lateral movement detection |

Sensor agents, internal and DMZ alike, read their honeypot's log from a volume and are attached only to `mgmt_net`, so they cannot bridge a sensor zone and the management plane.

Every sensor has a **zone**: `dmz` or `internal`. The zone is taken from the **sensor registry** (Section 12), not from the sensor's own claim; this way a compromised sensor cannot present itself as being in a different zone.

| Zone | Typical attacker | Signal value | Volume | Decision behavior |
|---|---|---|---|---|
| `dmz` | Mass scanners, brute-force, botnets | Medium | High | Score-based `AUTO_BLOCK` / `PENDING_APPROVAL` / `MONITOR` |
| `internal` | Intruder already inside, insider threat | Very high | Very low | Score-independent `ALERT` (a perimeter block has no effect on an attacker inside) |

### 9.2 Placement Principles (for a real deployment)

1. **DMZ:** Honeypots in the same IP block as real internet-facing servers, at neighboring addresses. Tools that scan sequentially touch the honeypot on their way to (or before reaching) the real server.
2. **Internal network:** At least one honeypot in every segment (user, server, management).
3. **Next to critical assets:** With attractive names (e.g. `db-backup-02`) next to database and file servers.
4. **Believability:** Hostnames, banners and port combinations consistent with the environment; default Cowrie settings are not used.
5. **Invisibility:** Not listed in DNS, inventory or application configurations.
6. **Your own tools:** The organization's vulnerability scanner and monitoring systems are added to the static whitelist; in practice this is the most common source of false positives.
7. **Isolation:** Outbound traffic from honeypots to the outside and to real systems is blocked; management traffic flows only over `mgmt_net`.

---

## 10. Data Contracts (Schemas)

All services conform to these schemas. **A schema change requires an ADR** and `schema_version` is incremented.

### 10.1 RawEvent (sensor-agent → `raw-events`)

```json
{
  "schema_version": "1.0",
  "event_id": "b1c7e3a0-6f0e-4c1e-9a7b-2f2c1d9e8a11",
  "sensor_id": "ssh-01",
  "sensor_type": "honeypot_ssh",
  "timestamp": "2026-10-05T03:12:44.512Z",
  "src_ip": "172.30.0.15",
  "src_port": 51234,
  "dst_port": 22,
  "event_type": "login_failed",
  "details": { "username": "root", "password_masked": "1****6", "password_hmac": "9f2c…", "password_length": 6 }
}
```

| Field | Values |
|---|---|
| `sensor_type` | `honeypot_ssh`, `honeypot_http`, `auth_log` (optional secondary sensor) |
| `event_type` | `connection`, `login_failed`, `login_success`, `command`, `file_download`, `http_probe`, `http_exploit_attempt`. The list is not closed: unknown types are not rejected (Section 18.2) |

> Passwords are masked in the sensor agent before being sent to the message broker (Section 20.2). The sensor zone is not carried in the event; the engine adds it from the sensor registry.

Cowrie mapping:

| Cowrie `eventid` | `event_type` |
|---|---|
| `cowrie.session.connect` | `connection` |
| `cowrie.login.failed` | `login_failed` |
| `cowrie.login.success` | `login_success` |
| `cowrie.command.input` | `command` (`details.input`) |
| `cowrie.session.file_download` | `file_download` (`details.url`, `details.shasum`) |

HTTP honeypot mapping (`sensors/http-honeypot`, `parsers/http_parser.py`):

| Request | `event_type` |
|---|---|
| Any request to a decoy or unknown path (`/admin`, `/wp-login.php`, `/.env`, ...) | `http_probe` |
| Credential POST to a decoy login form (`/admin`, `/wp-login.php`) | `login_failed` (`details.username`, masked password) |
| A request carrying a known attack pattern (path traversal, SQL injection, log4shell, ...) | `http_exploit_attempt` (`details.rules` names the patterns) |

An attack pattern wins over a credential POST. A credential POST is `login_failed` and not `http_exploit_attempt` because `login_failed` is scored per attempt (Section 13.3, 20 + 2 per event, at most 50) while `http_exploit_attempt` is a flat 60, which would over-score ordinary brute force (#43).

### 10.2 NormalizedEvent (inside the pipeline)

`RawEvent` + the following fields:

```json
{
  "ip_class": "private",          // "public" | "private" | "reserved"
  "received_at": "2026-10-05T03:12:44.730Z",
  "sensor_zone": "dmz",           // from the sensor registry, not from the event
  "sensor_status": "ACTIVE",      // from the sensor registry
  "is_whitelisted": false,
  "source_confidence": 1.0        // from policy.yaml; 0 for a quarantined sensor
}
```

### 10.3 EnrichmentResult

```json
{
  "ip": "203.0.113.7",
  "providers": {
    "abuseipdb": { "status": "ok", "abuse_confidence": 92, "total_reports": 311, "country": "XX", "usage_type": "Data Center/Web Hosting/Transit", "cached": true },
    "virustotal": { "status": "skipped", "reason": "tiered_policy" },
    "geoip":      { "status": "ok", "country": "XX", "asn": 64500 }
  },
  "internal": { "first_seen": "2026-10-05T03:10:02Z", "events_10m": 47, "distinct_sensors_10m": 2, "previous_blocks": 1 },
  "completeness": "partial"       // "full" | "partial" | "none"
}
```

`status` values: `ok`, `cached`, `skipped`, `rate_limited`, `circuit_open`, `error`, `not_applicable` (private IP).

### 10.4 Decision

```json
{
  "decision_id": "…uuid…",
  "ip": "203.0.113.7",
  "score": 89,
  "breakdown": { "behavior": 80, "reputation": 92, "spread": 60, "weights_used": {"behavior": 0.40, "reputation": 0.35, "spread": 0.25}, "source_confidence": 1.0, "repeat_offender_bonus": 10, "total": 89 },
  "outcome": "AUTO_BLOCK",        // "AUTO_BLOCK" | "PENDING_APPROVAL" | "ALERT" | "MONITOR"
  "policy_version": 7,
  "triggering_event_id": "b1c7e3a0-…",
  "ttl_seconds": 3600,
  "strategy": "weighted_v1",
  "reason": "score>=80",
  "created_at": "…"
}
```

`breakdown` holds every input of the Section 13.3 formula, so the score can be recomputed from it: `0.40×80 + 0.35×92 + 0.25×60 = 79.2`, plus the repeat-offender bonus `10` → `89.2`, × `source_confidence 1.0` → `89`. `total` always equals `score`; the schema rejects a decision where they differ (ADR-018).

### 10.5 BlockCommand (`actions` queue → action-agent)

```json
{ "command_id": "…", "action": "BLOCK", "ip": "203.0.113.7", "ttl_seconds": 3600, "decision_id": "…", "actor": "system" }
```

`action`: `BLOCK` | `UNBLOCK`. `actor`: `system` | `analyst:<username>`.

### 10.6 Heartbeat (sensor-agent → `sensor.heartbeat.<sensor_id>`)

```json
{
  "schema_version": "1.0",
  "sensor_id": "ssh-04",
  "sensor_type": "honeypot_ssh",
  "declared_zone": "dmz",
  "agent_version": "1.3.0",
  "supported_schema_versions": ["1.0"],
  "buffer_bytes": 0,
  "events_since_last": 42,
  "timestamp": "2026-10-05T03:13:00Z"
}
```

`declared_zone` is only a suggestion at first registration; the authoritative value is written to the `sensors` table upon administrator approval. Approval confirms the declared zone as it is; the approve action takes no zone. A wrong zone is corrected in the agent's `SENSOR_ZONE`, which sends the sensor back to `QUARANTINED` (Section 12.3, step 2).

---

## 11. Messaging (RabbitMQ)

| Exchange / Queue | Type | Producer | Consumer | Note |
|---|---|---|---|---|
| `threatnet.events` (topic exchange) | exchange | sensor-agent | — | Routing key: `event.<sensor_type>.<event_type>` |
| `raw-events` | durable queue | — | engine | Bound to `event.#` |
| `decisions` (fanout exchange) | exchange | engine | panel backend | Live panel feed |
| `actions` | durable queue | engine, panel backend | action-agent | BlockCommand |
| `*.dlq` | dead letter queue | — | — | Poison messages after 3 failed attempts |
| `sensor-heartbeats` | durable queue | sensor-agent (`sensor.heartbeat.*`) | engine registry | Section 12 |
| `config.reload` (fanout exchange) | exchange | `make policy-reload` | all engine instances | Immediate policy reload |
| `alerts` (fanout exchange) | exchange | engine, action-agent | panel | Alerts (Section 22.5) |

Rules:
- Messages are published with `delivery_mode=2` (persistent).
- Consumers use **manual ack**; ack is sent only after the result is written to the database.
- `prefetch_count=20`.
- **Idempotency:** `event_id` and `command_id` are UNIQUE in the database. If the same message arrives a second time it is silently acked (a natural consequence of at-least-once delivery).
- This structure directly satisfies the quality scenario "analysis engine down for 5 min → no event loss".
- **Security:** All connections use TLS (`amqps`). Every service and every sensor has its own user; permissions follow the principle of least privilege (sensors can only write, see Section 12.2).
- **Publisher confirms:** The sensor agent and the engine verify with a confirm that the broker accepted the message; if no confirm arrives the message is written to the buffer.
- **Overflow policy:** max length and `reject-publish` overflow on the `raw-events` queue, applied as a RabbitMQ **policy** (`max-length`, `overflow`), not as queue arguments, so the limit can be changed on a running broker; a queue argument cannot be changed without deleting the queue. If the queue is full the publish is rejected and the agent switches to its local buffer (ADR-016).
- **Work queues are quorum queues.** `raw-events` and `actions` are declared as quorum queues (durable, as required) with `x-delivery-limit: 3` and a dead-letter route to `<queue>.dlq`: the broker counts deliveries, so "to the DLQ after 3 failed attempts" needs no application bookkeeping. A message that can never succeed (invalid, rejected event) is rejected without requeue and goes to the DLQ at once.

---

## 12. Sensor Lifecycle: Registration, Heartbeat, Quarantine

Goal: new sensors are added **without restarting any component** (NFR-06), and fake/compromised sensors cannot affect decisions (NFR-09).

### 12.1 States

| State | Meaning | What happens to events? |
|---|---|---|
| `QUARANTINED` | Seen for the first time, or metadata changed | Recorded, visible on the panel, `source_confidence = 0` → decision at most `MONITOR` |
| `ACTIVE` | Approved by an administrator | Scored with full weight |
| `OFFLINE` | No heartbeat for 90 s | Alert; events that still arrive are scored with full weight (a health state, not a trust state); back to `ACTIVE` only when a heartbeat arrives, not on an event |
| `DISABLED` | Temporarily disabled by an administrator | Events recorded, not scored |
| `REJECTED` | Rejected by an administrator | Credentials revoked with `make sensor-revoke`, a manual step (the panel has no broker administration rights); until then events still arriving are recorded with `source_confidence = 0` → `MONITOR`, and the panel shows that the credentials are still active. Afterwards events are rejected at the broker level. A rejected `sensor_id` is never issued again (`sensor_admin.py` refuses it) |

State diagram: Section 24.4.

### 12.2 Identity and Authorization

- Every sensor has **its own** RabbitMQ user; the username equals the `sensor_id` (generated by `tools/sensor_admin.py`).
- Permission: write only to the `threatnet.events` exchange; restricted via RabbitMQ topic authorization to routing keys `event.<own sensor_type>.*` and `sensor.heartbeat.<own sensor_id>`. No read permission.
- The agent sets the AMQP `user_id` property on every message; RabbitMQ itself verifies that it equals the connection user. The engine additionally compares `user_id` with the `sensor_id` in the body; if they don't match the event is rejected and a security alert is raised (an attempt to impersonate another sensor).

### 12.3 Heartbeat

Every 30 s with routing key `sensor.heartbeat.<sensor_id>` (schema: Section 10.6). The engine's registry module:

1. Unknown `sensor_id` → insert into the `sensors` table as `QUARANTINED`, publish a `sensor_registered` notification (Section 22.5).
2. Known sensor whose metadata (`sensor_type`, `zone`, major version of `agent_version`) differs from the registry:
   - `ACTIVE` or `OFFLINE` → move to `QUARANTINED`, alert;
   - `DISABLED` → stays `DISABLED` (the administrator's decision is not overridden), alert; after `enable` the next heartbeat quarantines it;
   - already `QUARANTINED` → the stored metadata are updated to the new values, so the administrator approves what the sensor claims now.
3. Otherwise update `last_heartbeat_at`; if `OFFLINE`, return it to `ACTIVE`, close its open `OFFLINE` alert and publish a `sensor_recovered` notification.
4. Periodic check (every 30 s): `ACTIVE` sensors whose `last_heartbeat_at` is older than 90 s → `OFFLINE` + alert. The conditional update repeats the age condition (`WHERE status = 'ACTIVE' AND last_heartbeat_at < now() - interval '90 seconds'`), so a heartbeat committed by the other instance in between keeps the sensor `ACTIVE`. Silent `DISABLED` and `QUARANTINED` sensors are not checked and raise nothing; the panel shows their `last_heartbeat_at`. Runs as a periodic job (below).

Steps 1–4 write an audit row with actor `system:registry`, like every other status change (Section 16).

The engine caches sensor status in Redis (`sensor:{id}:status`, TTL 60 s); the database is not queried on every event. The cache is **write-through**: whoever changes a sensor's status (the registry on a heartbeat, the panel on approve / reject / disable / enable) writes the database first and then overwrites the cache entry; if the cache write fails it deletes the entry. A status change therefore takes effect on the next event, not after the TTL; the TTL only bounds staleness if both the write and the delete fail.

**Periodic jobs with two engine instances (ADR-012).** Every periodic job (the `OFFLINE` check above, the approval timeout in Section 13.4, the retention cleanup in Section 20.3) runs on both instances but does work on only one per run: it first calls `pg_try_advisory_lock(<job key>)` and skips the run if another instance holds the lock. PostgreSQL rather than Redis holds the lock, so the jobs still run in Redis degraded mode, and the lock is released automatically if the holder's connection dies. Every transition a job makes is a conditional update (`UPDATE … WHERE state = <expected> … RETURNING`), and audit rows and alerts are written only for the rows actually returned, so even an accidental double run produces each transition once.

### 12.4 Trade-off

Quarantine delays a new sensor's usefulness until administrator approval. In return, a sensor with stolen credentials or a wrong configuration is prevented from getting legitimate IPs blocked. Events before approval are not re-scored retroactively (a simplicity choice). Rationale: ADR-009.

---

## 13. Analysis Pipeline — Step by Step

The engine is a modular monolith Python process (ADR-008) and, being stateless, runs as two instances (ADR-012). Every step implements the same interface (Pipes and Filters):

```python
class Filter(Protocol):
    async def process(self, ctx: PipelineContext) -> PipelineContext | None:
        """Returning None drops the event from the pipeline (e.g. a duplicate event)."""
```

`PipelineContext` carries the event, the enrichment result, the score and the decision. Pipeline: `Normalizer → Enricher → Scorer → DecisionMaker → Persister → Publisher`.

### 13.1 Normalization

1. Schema validation with Pydantic; invalid message → DLQ.
2. Convert the IP to canonical form (`ipaddress.ip_address`), determine `ip_class` (`is_private`, `is_reserved`).
3. Convert the timestamp to UTC; reject timestamps in the future (> 60 s).
4. If `event_id` has already been processed, return `None` (idempotency).
5. Whitelist check (set in Redis + CIDR list) → `is_whitelisted`.
6. Write `received_at`. Take `sensor_zone` and `sensor_status` from the sensor registry (cached in Redis, Section 12). If `user_id` ≠ `sensor_id`, reject the event and raise a security alert. Take `source_confidence` from the policy (`scoring.source_confidence`); 0 if the sensor is `QUARANTINED` or `DISABLED`.
7. Update the Redis sliding window counters:
   - `win:events:{ip}` → sorted set, events in the last 10 minutes; member = `<event_type>|<event_id>` (the type is needed for the behaviour score), score = event timestamp
   - `win:sensors:{ip}` → sensors that saw it in the last 10 minutes; member = `sensor_id`, score = latest event timestamp
   Using `event_id` / `sensor_id` as the member makes the update idempotent: an event redelivered after a crash between this step and the database write is added again with the same member and is not counted twice (Section 11, Rule 7).

### 13.2 Enrichment

Goal: collect external and internal context about the IP **without burning API quota** and **without stopping the pipeline even if an external service fails**.

#### Adapter interface (Adapter + Factory)

```python
class ThreatIntelAdapter(ABC):
    name: str                      # "abuseipdb", "virustotal", "geoip", "mock"
    cache_ttl_seconds: int
    @abstractmethod
    async def lookup(self, ip: str) -> ProviderResult: ...

def build_adapters(config: Settings) -> list[ThreatIntelAdapter]:
    """Factory: builds adapters from the ENABLED_PROVIDERS list in .env."""
```

Adding a new source = a new `ThreatIntelAdapter` subclass + registration in the factory. **No other file changes.** (Extensibility quality scenario.)

#### Providers

| Provider | Request | Fields used | Free quota (approximate, check current values) | Cache TTL |
|---|---|---|---|---|
| AbuseIPDB | `GET https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90` header `Key: <API_KEY>` | `abuseConfidenceScore`, `totalReports`, `countryCode`, `usageType`, `isp` | ~1000 queries/day | 6 hours |
| VirusTotal v3 | `GET https://www.virustotal.com/api/v3/ip_addresses/{ip}` header `x-apikey: <API_KEY>` | `data.attributes.last_analysis_stats` (`malicious`, `suspicious`, `harmless`, `undetected`) | ~4 requests/min, ~500/day | 12 hours |
| GeoIP (MaxMind GeoLite2, local DB) | Local file read | country, ASN | Unlimited (local) | No cache needed |
| Mock (lab) | Local JSON file | Predefined reputation for lab IPs | Unlimited | — |
| Internal history | PostgreSQL + Redis windows | first seen, previous blocks, window counters | — | — |

> **Lab reality (very important):** Attacker containers use private IPs (`172.x`); external APIs return no meaningful data for these IPs and private IPs must not be sent to external services. Therefore:
> - If `ip_class == "private"`, external adapters return `not_applicable` and the **MockThreatIntelAdapter** takes over (lab IP → reputation mapping in `policy/mock_reputation.json`, mounted at `/etc/threatnet/mock_reputation.json`, see `MOCK_REPUTATION_FILE` in Section 17.1).
> - To show that the real APIs work there is a separate **"replay" demo mode**: synthetic events are produced from a small list of known malicious public IPs; these IPs really are looked up in AbuseIPDB, but no real traffic is sent anywhere. **Source (#13):** about 10 IPv4 addresses from the public blocklist.de SSH list, refreshed shortly before the demo and **not committed** (third-party addresses stay out of the repository), plus three well-known benign resolvers as controls that must end in `MONITOR`.

#### Tiered enrichment policy (quota saving)

0. If all of the IP's events in the window are only `connection`/`http_probe`, external sources are **not queried at all** (quota protection and NFR-10; `enrichment.skip_external_for_event_types_only`).
1. First **internal sources** and **GeoIP** (free).
2. Then **AbuseIPDB** (generous quota).
3. **VirusTotal is called only in the ambiguous band:** if the AbuseIPDB score is between 20 and 79, or AbuseIPDB is unreachable. VT quota is not spent on clearly good/clearly bad IPs.

This is a trade-off: a second opinion is lost for some IPs, in return the quota lasts for days. Recorded in ADR-006.

#### Cache (Cache-Aside)

```
key: ti:{provider}:{ip}     value: ProviderResult JSON     TTL: per provider
negative result (no record): same key, TTL = 1 hour
```

Flow: if in cache, use it (`status: cached`) → otherwise get permission from the rate limiter → call → write.

#### Rate limiter (Token Bucket, Redis)

- Key: `rl:{provider}`; 4 tokens/min for VirusTotal, daily quota / 24 hours for AbuseIPDB.
- If no token is available the request **does not wait**; the provider returns `rate_limited` and the pipeline continues.

#### Circuit Breaker

- States: `CLOSED → OPEN → HALF_OPEN`.
- 5 consecutive failures (timeout 3 s, 5xx, 429) → `OPEN`, no calls for 60 s (`circuit_open`).
- After 60 s `HALF_OPEN`: a single attempt; on success `CLOSED`, otherwise `OPEN` again.
- State is kept in Redis so the panel can show it.

#### Completeness

`full` if all providers are `ok/cached`, `partial` if at least one failed, `none` if none are available. Scoring takes this into account (see 13.3).

### 13.3 Scoring (Strategy pattern)

```python
class ScoringStrategy(ABC):
    name: str
    @abstractmethod
    def score(self, ctx: PipelineContext) -> ScoreBreakdown: ...
```

Default: `WeightedScoringStrategy` (`weighted_v1`). The active strategy is selected with `SCORING_STRATEGY` in `.env`.

**Three components (each 0–100):**

**a) Behavior score (`behavior`)** — the heaviest event type in the last 10 minutes + repetition:

| Event | Base score |
|---|---|
| `connection`, `http_probe` | 10 |
| `login_failed` | 20 + (count × 2), at most 50 |
| `http_exploit_attempt` | 60 |
| `login_success` (login to the honeypot) | 70 |
| `command` | 80 |
| `file_download` | 100 |

Behavior score = the highest applicable value in the list.

> These scores live in `policy.yaml > scoring.event_scores`, not in code. An unknown event type gets `unknown_event_score` (15) and is flagged on the panel as an "unmapped event type" (tolerant reader, Section 18.2).

**b) Reputation score (`reputation`)** = `max(abuse_confidence, vt_malicious_ratio × 100)`, where `vt_malicious_ratio = (malicious + 0.5 × suspicious) / total engines`.

**c) Spread score (`spread`)** — number of distinct sensors that saw the IP in the last 10 minutes: 1 → 0, 2 → 60, 3+ → 100.

**Combination:**

```
weights: behavior 0.40, reputation 0.35, spread 0.25
if there is no reputation data (completeness == "none"):
    reputation is excluded, remaining weights are renormalized proportionally
    (behavior 0.615, spread 0.385)
raw = Σ(weight × component)
if previously blocked: raw += 10   (repeat offender)
score = min(100, round(raw × source_confidence))
```

> Thanks to `source_confidence`, an IP seen only by `auth_log` scores at most `(100 + 10) × 0.5 = 55` (the repeat-offender bonus is multiplied too); it cannot be automatically blocked on its own, but combined with a honeypot signal it can cross the threshold. This is a design decision against the "real user mistyped their password" false positive.

`breakdown` is always stored with the decision → traceability scenario.

**Example:** Brute-force on 2 sensors + successful login to the honeypot (`login_success`), AbuseIPDB 92:
`0.40×70 + 0.35×92 + 0.25×60 = 28 + 32.2 + 15 = 75.2 → 75` → `PENDING_APPROVAL`.
If the same IP runs a command: `0.40×80 + 32.2 + 15 = 79.2`; if it touches a third sensor: `32 + 32.2 + 25 = 89` → `AUTO_BLOCK`.

### 13.4 Decision (Policy engine)

Order matters:

1. `is_whitelisted` → always `MONITOR` (whatever the score). Reason `whitelisted`.
2. `source_confidence == 0` (quarantined/disabled sensor) → `MONITOR`. Reason `sensor_not_active`.
3. `sensor_zone == "internal"` → score-independent `ALERT` (ADR-010). Reason `internal_zone`. If an alert for this IP is still open (`ALERTED`, not yet closed by the analyst) → no new decision, only update the score.
4. If an active block already exists → do not produce a new decision, only update the score.
5. If a `PENDING_APPROVAL` already exists: score ≥ `auto_block_threshold` → escalate to `AUTO_BLOCK`; otherwise → no new decision, only update the score.

Rules 3–5 keep **one open item per IP**: an insider who runs fifty commands raises one alert, and an IP that keeps probing stays one entry in the approval queue, with its score kept up to date.
6. Score ≥ `auto_block_threshold` (80) → `AUTO_BLOCK`
7. `approval_threshold` (50) ≤ score < 80 → `PENDING_APPROVAL` (panel approval queue; `MONITORING` after `approval_timeout_minutes`, marked "timed out"; a timeout never escalates to a block, #10: an attack that continues pushes the score to ≥ 80 and rule 5 blocks it anyway)
8. Score < 50 → `MONITOR`

**TTL (increasing penalty):** first block 1 hour; each subsequent block of the same IP doubles it; upper bound 24 hours.

Thresholds, weights, zone rules and TTLs are not hard-coded; they live in `policy.yaml` (Section 17.2).

**Concurrency between the two engine instances (ADR-012).** Steps 4–8 and the persistence of the decision (Section 13.5) run in **one database transaction that holds a row lock on the IP's indicator** (`INSERT … ON CONFLICT DO NOTHING`, then `SELECT … FOR UPDATE` on `indicators.ip`). If two events of the same IP are processed at the same time on different instances, the second waits for the first to commit and then sees its result, so rules 4 and 5 ("active block exists", "pending approval exists") hold and at most one decision is produced. The lock is per IP and held only for the decision and its write, so different IPs are processed in parallel.

### 13.5 Persistence and publishing

The decision (with `policy_version` and `triggering_event_id`) + breakdown + enrichment are written to PostgreSQL in a single transaction, then published to the `decisions` exchange; for `AUTO_BLOCK` a `BlockCommand` is sent to the `actions` queue. **Write first, then publish, ack last.**

---

## 14. Action Agent

- Consumes the `actions` queue; turns the command into a **Command** object (`BlockCommand.execute()`, `BlockCommand.undo()`).
- Works behind the `FirewallAdapter` interface: `IpsetFirewallAdapter` (real), `DryRunFirewallAdapter` (test).
- **Defense in depth:** Checks the whitelist *again* before applying. Even if the engine has a bug, a whitelisted IP is not blocked.
- Commands are idempotent (`ipset add ... -exist`). `indicators.block_count` is incremented only by a conditional update that succeeds when the indicator was not already `BLOCKED` with an unexpired block, so a duplicate or concurrent `BLOCK` for the same IP does not escalate the next TTL early (ADR-005).
- Writes the result (`executed`, `failed`, `skipped_whitelisted`) to the `actions` table and the audit log.
- The TTL is handled by the `ipset` timeout; the agent also periodically moves expired blocks to `EXPIRED` (for panel consistency).
- Commands reach the gateway over a minimal HTTP receiver on `mgmt_net` (`POST /block`, `POST /unblock` with a bearer token, unauthenticated `GET /health` with `boot_id` and `rules_loaded`; ADR-020). The agent needs no capabilities and no host access.
- If the `ipset` command fails (`5xx`, `503` or a transport error): 3 retries (1, 2, 4 s); then `failed`, indicator `BLOCK_FAILED` and an alert (Section 21). `4xx` answers (invalid input, wrong token) are deterministic and are not retried: `failed` at once (ADR-020).
- The agent polls `/health` every `GATEWAY_CHECK_INTERVAL_S`; when `boot_id` changes it re-applies every unexpired block with its remaining TTL (Section 21, gateway restart).

---

## 15. Database Schema (summary)

| Table | Key fields |
|---|---|
| `events` | `event_id` (PK), `sensor_id`, `sensor_type`, `sensor_zone`, `src_ip`, `event_type`, `details` (JSONB), `ts`, `received_at`; index `(src_ip, ts)` |
| `indicators` | `ip` (PK), `state`, `current_score`, `first_seen`, `last_seen`, `block_count` |
| `enrichments` | `id`, `ip`, `providers` (JSONB), `completeness`, `created_at` |
| `decisions` | `decision_id`, `ip`, `score`, `breakdown` (JSONB), `outcome`, `strategy`, `policy_version`, `triggering_event_id`, `ttl_seconds`, `created_at` |
| `approvals` | `decision_id`, `status` (`pending/approved/rejected`), `analyst`, `resolved_at` |
| `actions` | `command_id`, `ip`, `action`, `actor`, `status`, `executed_at`, `expires_at` |
| `whitelist` | `cidr`, `note`, `added_by` |
| `audit_log` | `id`, `ts`, `actor`, `action`, `target`, `payload` (JSONB), `prev_hash`, `hash` — **append-only**; `hash = SHA256(prev_hash + row content)` (ADR-014) |
| `sensors` | `sensor_id` (PK), `sensor_type`, `zone`, `status`, `agent_version`, `first_seen`, `last_heartbeat_at`, `approved_by`, `approved_at` |
| `config_versions` | `version` (PK), `content` (JSONB), `loaded_at`, `loaded_by` |
| `alerts` | `id`, `ts`, `severity`, `type`, `target`, `details` (JSONB), `acknowledged_by` |

`indicators.state` values match the state diagram (Section 24.3) exactly: `DETECTED`, `ENRICHED`, `SCORED`, `PENDING_APPROVAL`, `BLOCKED`, `BLOCK_FAILED`, `ALERTED`, `MONITORING`, `EXPIRED`.

**Database roles:** `engine_rw` (write events/decisions), `panel_rw` (approvals, whitelist), `action_rw` (actions); no application role has `UPDATE`/`DELETE` on `audit_log`. Migrations are done with Alembic and are additive only.

---

## 16. Panel

### REST API

| Method | Path | Description |
|---|---|---|
| GET | `/api/events?ip=&limit=` | Recent events |
| GET | `/api/indicators?state=` | Indicators |
| GET | `/api/indicators/{ip}` | Detail: events, enrichment, decision history and score breakdown |
| GET | `/api/approvals?status=pending` | Approval queue |
| POST | `/api/approvals/{decision_id}/approve` | Approve → `BlockCommand` (`actor=analyst:x`) |
| POST | `/api/approvals/{decision_id}/reject` | Reject → `MONITORING` |
| POST | `/api/blocks` | Manual block `{ip, ttl_seconds, reason}` |
| DELETE | `/api/blocks/{ip}` | Unblock → `UNBLOCK` command |
| GET/POST/DELETE | `/api/whitelist` | Whitelist management |
| GET | `/api/health` | Queue depths, circuit breaker states, provider quotas |
| GET | `/api/sensors` | Sensors and their states |
| POST | `/api/sensors/{id}/approve` · `/reject` · `/disable` · `/enable` | Sensor lifecycle (`admin` only) |
| GET | `/api/alerts` · POST `/api/alerts/{id}/ack` | Alerts |
| GET | `/api/config` | Active policy version and content (read-only) |
| GET | `/api/audit/verify` | Hash chain verification result (`admin` only) |
| GET | `/metrics` | Prometheus metrics |
| WS | `/ws/live` | Live stream from the `decisions` and `alerts` exchanges (Observer) |

Sensor actions are accepted only from these states, otherwise `409 Conflict` (Section 24.4): `approve` from `QUARANTINED`; `enable` from `DISABLED`; `disable` from `ACTIVE` or `OFFLINE`; `reject` from every state except `REJECTED`, so a compromised sensor that is already active can be shut down. `reject` does not revoke the broker credentials (Section 12.1).

Authentication: session-based login, argon2 password hashing, CSRF protection, failed-login limit. Two roles: `analyst` (approval, manual block, alerts) and `admin` (additionally sensors, whitelist, audit). The static whitelist cannot be changed from the panel. All write operations go to `audit_log`.

### Screens
1. **Live stream:** events and decisions, score color-coded.
2. **Approval queue:** with score breakdown; approve/reject.
3. **Active blocks:** remaining TTL, remove button.
4. **Indicator detail:** timeline + why it got this score.
5. **System health:** queue depth, circuit breakers, quota usage, mean detection→block time, engine instances, policy version, degraded mode indicator.
6. **Sensors:** state, zone, last heartbeat, buffer fill; approve/reject for quarantined sensors.
7. **Alerts:** internal-zone `ALERT`s on top; `BLOCK_FAILED`, sensor offline, security alerts.

---

## 17. Configuration Reference

There are two kinds of configuration, and the distinction is deliberate (ADR-011):

| Kind | Where | When changed |
|---|---|---|
| **Infrastructure / secrets** | Environment variables (`.env`) | Service is restarted (rolling) |
| **Behavior / policy** | `policy/policy.yaml` | **Hot-reloaded**, no restart |

### 17.1 Environment Variables

| Variable | Service | Example / default | Description |
|---|---|---|---|
| `RABBITMQ_URL` | all | `amqps://engine:***@rabbitmq:5671/` | Service-specific user |
| `RABBITMQ_ADMIN_USER` / `RABBITMQ_ADMIN_PASSWORD` | rabbitmq, `tools/lab_setup.py` | `admin` / — | Broker bootstrap only; no service connects with it |
| `LAB_SENSOR_PASSWORD` | `tools/lab_setup.py`, attack-sim | — | Lab only: password of the lab sensor users until `sensor_admin.py` issues per-sensor credentials (#47) |
| `RAW_EVENTS_MAX_LENGTH` | engine, `tools/lab_setup.py` | `100000` | Max length of `raw-events`, applied as a broker policy (ADR-016; final value after the load test). Until `shared/mq.py` moves to the policy it is still a queue argument |
| `ENGINE_DEDUP_TTL_S` | engine | `86400` | Interim: how long a processed `event_id` is remembered in Redis until `events.event_id` is UNIQUE in PostgreSQL (#87) |
| `REDIS_URL` | engine, panel, action-agent | `redis://redis:6379/0` | |
| `DATABASE_URL` | engine, panel, action-agent | `postgresql+asyncpg://...` | Service-specific DB role |
| `ABUSEIPDB_API_KEY` | engine | — | Never committed |
| `VT_API_KEY` | engine | — | Never committed |
| `ENABLED_PROVIDERS` | engine | `geoip,abuseipdb,virustotal,mock` | Adapter factory input |
| `SCORING_STRATEGY` | engine | `weighted_v1` | |
| `POLICY_FILE` | engine | `/etc/threatnet/policy.yaml` | |
| `POLICY_RELOAD_INTERVAL_S` | engine | `5` | File change polling interval |
| `ENGINE_INSTANCE_ID` | engine | `engine-a` | To tell instances apart in logs and metrics |
| `GEOIP_DB_PATH` | engine | `/data/GeoLite2-ASN.mmdb` | |
| `MOCK_REPUTATION_FILE` | engine | `/etc/threatnet/mock_reputation.json` | Lab IP reputations |
| `REPLAY_MODE` | attack-sim | `false` | Section 13.2 replay demo |
| `SENSOR_ID` | sensor-agent | `ssh-01` | Same as the RabbitMQ username |
| `SENSOR_TYPE` | sensor-agent | `honeypot_ssh` | |
| `SENSOR_ZONE` | sensor-agent | `dmz` | Only declared in the heartbeat; the authoritative source is the sensor registry |
| `SENSOR_LOG_PATH` | sensor-agent | `/cowrie/var/log/cowrie/cowrie.json` | |
| `SENSOR_BUFFER_PATH` | sensor-agent | `/var/lib/agent/buffer.jsonl` | |
| `SENSOR_BUFFER_MAX_MB` | sensor-agent | `100` | |
| `HEARTBEAT_INTERVAL_S` | sensor-agent | `30` | |
| `PASSWORD_HMAC_KEY` | sensor-agent | — | Section 20 |
| `HTTP_HONEYPOT_LOG_PATH` | http-honeypot | `/var/log/http-honeypot/access.json` | JSON access log the HTTP sensor agent tails (`SENSOR_LOG_PATH` of that agent). Sensor-local: contains the credential fields of login POSTs in clear (Section 36) |
| `HTTP_HONEYPOT_PUBLIC_PORT` | http-honeypot | `80` | Port reported as `dst_port`; the container itself listens on 8080 and Compose maps the public port. The honeypot also reads `SENSOR_ID` |
| `FIREWALL_ADAPTER` | action-agent | `ipset` | `ipset` \| `dryrun` |
| `IPSET_NAME` | action-agent | `threatnet_block` | |
| `GATEWAY_URL` | action-agent | `http://gateway:9099` | Gateway command receiver on `mgmt_net` (ADR-020) |
| `GATEWAY_TOKEN` | action-agent, gateway | — | Bearer token for `/block` and `/unblock`; never committed or logged |
| `GATEWAY_CHECK_INTERVAL_S` | action-agent | `10` | `/health` polling; a new `boot_id` triggers re-applying active blocks |
| `EXPIRY_SWEEP_INTERVAL_S` | action-agent | `30` | Moves expired blocks to `EXPIRED` (Section 14) |
| `PANEL_SECRET_KEY` | panel | — | Session signing |
| `LOG_LEVEL` | all | `INFO` | |
| `METRICS_PORT` | engine, action-agent, panel | `9100` | |

### 17.2 `policy.yaml` (full example)

```yaml
version: 7                      # Incremented on every change; written to every decision as policy_version
windows:
  behavior_seconds: 600
  spread_seconds: 600

scoring:
  strategy: weighted_v1
  weights: { behavior: 0.40, reputation: 0.35, spread: 0.25 }
  repeat_offender_bonus: 10
  event_scores:                 # New event type = one line here (no code change)
    connection: 10
    http_probe: 10
    login_failed: { base: 20, per_event: 2, max: 50 }
    http_exploit_attempt: 60
    login_success: 70
    command: 80
    file_download: 100
  unknown_event_score: 15       # Tolerant reader: unknown types are not rejected
  spread_scores: { "1": 0, "2": 60, "3+": 100 }
  source_confidence:
    honeypot_ssh: 1.0
    honeypot_http: 1.0
    auth_log: 0.5
    default: 0.5                # New sensor types not defined in the policy

decision:
  auto_block_threshold: 80
  approval_threshold: 50
  approval_timeout_minutes: 240
  zone_rules:
    dmz: score_based
    internal: alert             # Score-independent ALERT

ttl:
  initial_seconds: 3600
  multiplier: 2
  max_seconds: 86400

enrichment:
  skip_external_for_event_types_only: [connection, http_probe]   # Quota protection
  virustotal_when_abuseipdb_between: [20, 79]
  cache_ttl_seconds: { abuseipdb: 21600, virustotal: 43200, negative: 3600 }
  timeout_seconds: 3
  circuit_breaker: { failure_threshold: 5, open_seconds: 60 }

normalization:
  max_clock_skew_seconds: 60    # Events further in the future are rejected (Section 13.1, step 3)

whitelist_static:               # Cannot be deleted from the panel; changed only in this file
  - 172.20.0.0/16               # mgmt_net
  - 172.21.0.1/32               # gateway
  - 10.99.0.5/32                # the organization's vulnerability scanner (example)
```

### 17.3 Hot Reload Rules

1. The engine polls the file's modification time every `POLICY_RELOAD_INTERVAL_S`; it can also be triggered immediately with a `config.reload` fanout message.
2. The new file is validated with Pydantic (`PolicyConfig` in `shared/threatnet_shared/schemas.py`; strict except the `enrichment` section, so a typo in a threshold is rejected; a policy in which a non-honeypot source alone could reach `auto_block_threshold` is rejected too, NFR-03, ADR-017). **If invalid, the old policy is kept** and an alert is raised. Without a valid policy at start-up the engine does not start.
3. If `version` is not greater than the previous version, the load is rejected.
4. The valid policy is swapped atomically (an event in flight completes with the old version).
5. Every policy version is written to the `config_versions` table with its content and who loaded it; every decision carries `policy_version`. So the question "which rules was this decision made with?" can always be answered.
6. Both engine instances read the same file; a brief version difference is acceptable (decisions record which version they used anyway).

---

## 18. Evolution and Uninterrupted Change

Goal (NFR-06): when the organization adds a new honeypot or sensor, or the engine is updated, the system is not taken down for maintenance and no events are lost.

### 18.1 Types of Change

| Change | Example | What changes? | Downtime |
|---|---|---|---|
| New sensor of an existing type | New SSH honeypot | No code; only credentials + container | None |
| New sensor type, known event types | Telnet / RDP honeypot | Only that sensor's parser (deployed with the sensor) | None |
| New event type or score adjustment | `smb_access` | `policy.yaml` | None (hot reload) |
| New intelligence source / scoring strategy | New adapter | Engine code | None (rolling update) |
| Schema change | New optional field | `shared/` + ADR | None (additive only) |
| Broker / database upgrade | RabbitMQ version | Infrastructure | **Yes** (no clustering in the prototype) |

### 18.2 Principles

1. **Normalization at the edge (ADR-013):** Every sensor agent converts its own format into the common schema. The core is unaffected by sensor diversity (anti-corruption layer).
2. **Tolerant reader:** The engine does not reject an unknown event type; it processes it with `unknown_event_score` and shows an "unmapped event type" warning on the panel. A sensor can be updated before the engine.
3. **Additive-only schema:** Fields are not deleted, their meaning does not change, they are not renamed. New fields are optional. The major `schema_version` is incremented only for a breaking change; in that case a new queue (`raw-events.v2`) is opened and both versions run in parallel for a while.
4. **Stateless engine and competing consumers (ADR-012):** The engine holds no state in memory that could be lost. Two instances (`engine-a`, `engine-b`) consume the same queue.
5. **Configuration hot, code rolled (ADR-011):** No code is loaded dynamically into a running process.

### 18.3 Rolling Update of the Engine

Because Docker Compose recreates replicas all at once, two separate services are defined: `engine-a` and `engine-b`.

```bash
make engine-rollout        # runs the steps below in order
# 1. docker compose up -d --no-deps --build engine-a
# 2. wait until engine-a passes its health check (/health = ready, bound to the queue)
# 3. docker compose up -d --no-deps --build engine-b
# 4. engine-b health check
```

### 18.4 Graceful Shutdown

On `SIGTERM`:
1. Stop consuming new messages (`basic_cancel`).
2. In-flight messages are completed, written to the database and acked (at most 20 s).
3. Connections are closed and the process exits.
4. Messages not finished within 20 s remain unacked and RabbitMQ redelivers them to the other instance; idempotency prevents double processing.

### 18.5 Limits

RabbitMQ, PostgreSQL and Redis are single instances in the prototype; upgrading them without interruption requires clustering (RabbitMQ quorum queues, PostgreSQL replication, Redis Sentinel) and is out of scope. The sensor agents' local buffer prevents event loss during short broker outages.

---

## 19. System Security (STRIDE Threat Model)

A security system is itself a target. In particular, **getting legitimate IPs blocked** (self-inflicted denial of service) is an attractive goal for an attacker.

**STRIDE:** S = Spoofing, T = Tampering, R = Repudiation, I = Information disclosure, D = Denial of service, E = Elevation of privilege.

| No | Threat | STRIDE | Target | Mitigation | Residual risk |
|---|---|---|---|---|---|
| T-01 | A fake sensor injects fake events | S, T | Message broker | Per-sensor credentials, topic authorization, `user_id` verification, quarantine (Section 12) | Low |
| T-02 | A compromised real sensor gets a legitimate IP blocked with fake events | T | Decision engine | `spread` component is 0 for events from a single sensor; static whitelist; TTL; per-sensor event rate anomaly alert | **Medium** — accepted risk, reported |
| T-03 | Getting a legitimate IP blocked via IP spoofing | S | Decision engine | Score-raising events (`login_*`, `command`, `file_download`, `http_exploit_attempt`) require a completed TCP session and cannot be produced with a spoofed source IP. An IP with only `connection` events scores at most 10 behavior points (NFR-10) | Low |
| T-04 | Poisoning of external intelligence data (deliberately reporting an IP as bad) | T | Enrichment | Reputation alone cannot cross the threshold: without behavior at most `0.35 × 100 = 35` points. HTTPS, validation of response fields | Low |
| T-05 | Eavesdropping on or injecting messages into the message broker | I, T | RabbitMQ | TLS (`amqps`), least-privilege user per service, `mgmt_net` isolation | Low |
| T-06 | The panel is compromised and critical IPs are blocked or blocks are removed | E, T | Panel | Session-based authentication, argon2 password hashing, CSRF protection, login attempt limit, role separation (`analyst` / `admin`), static whitelist not modifiable from the panel, audit log of all operations | Medium |
| T-07 | The audit log is deleted or modified | R | PostgreSQL | The application DB role has only `INSERT` on `audit_log`; each row contains the hash of the previous row (hash chain); chain verification command (ADR-014) | Low |
| T-08 | Flooding the system with events | D | Pipeline | Per-sensor rate limit in the agent, queue length limit and `reject-publish` overflow policy (the agent switches to its local buffer), `prefetch` limit, queue depth alert (ADR-016) | Medium |
| T-09 | A honeypot is compromised and used as a jump point into the internal network | E | Network | Outbound traffic forbidden in honeypot containers, only the agent reaches `mgmt_net`, honeypot and agent in separate containers | Low |
| T-10 | Leakage of API keys and secrets | I | Repository, logs | Environment variables, `.env` not in git, secret scanning in CI (gitleaks), secret masking in logs | Low |
| T-11 | The system blocks its own infrastructure | D | Gateway | Management network, gateway and the organization's scanners on the static whitelist; second whitelist check in the action agent | Low |
| T-12 | Impersonating another sensor | S | Registry | If `user_id` ≠ `sensor_id`, event rejected and security alert | Low |

Detailed threat scenarios and test mapping: `docs/security/stride.md`. Security tests: Section 29.

---

## 20. Data Protection and Retention

> This section is a technical design decision, not a legal opinion. In a real deployment it must be reviewed with the organization's legal/KVKK (Turkish Personal Data Protection Law) unit. The prototype processes only synthetic data generated inside the lab.

### 20.1 Data Categories

| Data | Why sensitive? | Handling |
|---|---|---|
| Source IP address | May count as personal data | Stored for security purposes; limited retention |
| Attempted username | May reveal real account names | Stored in clear (needed for analysis), visible only to authorized roles |
| Attempted password | May be **real people's** passwords leaked elsewhere | **Plaintext is never stored** (below) |
| Executed commands | Attacker behavior | Stored |
| Downloaded file | Malware | File not stored; only URL and SHA-256 |
| Analyst account data | Personal data | argon2 hash; username in the audit log |

### 20.2 Password Handling

The sensor agent transforms the password **before** sending it to the message broker:

```json
"details": {
  "username": "root",
  "password_masked": "1****6",          // first and last character + length
  "password_hmac": "9f2c…",             // HMAC-SHA256(PASSWORD_HMAC_KEY, password)
  "password_length": 6
}
```

**Short-password rule:** For passwords of length 4 or less, `password_masked` consists entirely of asterisks (e.g. `"****"`); otherwise first and last character would largely expose 2–3 character passwords. If `PASSWORD_HMAC_KEY` is missing or empty, the sensor agent does not start.

Thanks to HMAC, frequency analyses such as "how many distinct IPs tried this password?" are possible, but the password itself cannot be recovered. The key exists only on the sensor agents.

**Sensor-local log (decided, #43):** the log a honeypot writes for its agent (`cowrie.json`, the HTTP honeypot access log) still contains the real password, because masking happens in the agent and the HMAC key exists only there. This log is parser **input**, not storage: it lives on a volume shared only between the honeypot and its agent, is never published, shipped or backed up, and nothing else mounts it. Masking in the honeypot instead would put the HMAC key on the most exposed container (T-09).

### 20.3 Retention Periods

| Data | Period | At the end of the period |
|---|---|---|
| Raw events (`events`) | 30 days | Deleted |
| Enrichment results | 30 days | Deleted |
| Decisions and actions | 1 year | Deleted |
| Audit log | 1 year | Archived (hash chain preserved) |
| Indicators with no activity for 90 days | 90 days | Last IP octet masked |
| Redis cache | TTLs in Section 17.2 | Deleted automatically |

The cleanup job is a scheduled task that runs daily (inside `engine`, on a single instance with a lock; see "Periodic jobs" in Section 12.3).

**Decided (#11):** every deletion and the indicator masking are implemented, with the periods configurable in `policy.yaml` (shortened for the demo, not in code). Indicators in an active state (`BLOCKED`, `BLOCK_FAILED`, `PENDING_APPROVAL`, `ALERTED`) are never masked. The 1-year audit archive is a **manual** admin step: automating it would need an application role that can delete audit rows, which ADR-014 forbids, and the project never reaches one year.

### 20.4 Access and Transfer

- Private IPs are never sent to any external service (FR-06).
- Only the IP address is sent to external services; event content, usernames or passwords are never sent.
- On the panel, raw event details are only visible to the `analyst` and `admin` roles.

---

## 21. Failure Modes

Every AI agent and developer handles failures according to this table; they do not invent their own solution.

| Component | Failure | Detection | System behavior | Recovery |
|---|---|---|---|---|
| RabbitMQ | Unreachable | Connection error, health check | Sensor agents write events to their local buffer (up to `SENSOR_BUFFER_MAX_MB`); engine and agents reconnect with exponential backoff | When the connection returns the buffer is drained oldest first, with exponential backoff, stopping at the first rejection; while the buffer is not empty, new events are appended to it, so order is kept. If the buffer fills up, the lowest-scoring events are dropped first (`connection`, `http_probe`), then the oldest event of any type; every drop is counted per type (`threatnet_agent_dropped_events_total`) and alerted. The agent never stops reading the honeypot log. The same path applies when the broker rejects a publish because `raw-events` is full (ADR-016) |
| Analysis engine (one instance) | Crashed | Health check, consumer count | The other instance takes over | Automatic restart |
| Analysis engine (both instances) | Both down | Queue depth alert | Events accumulate in the queue, no loss (NFR-02) | Accumulated events are processed on startup |
| Redis | Unreachable | Connection error | **Degraded mode:** no cache and no rate limiter → external API calls are stopped (quota protection), sliding windows are computed from PostgreSQL (slow), sensor status is read directly from the database. The panel shows degraded mode | Normal mode when Redis returns; the cache starts cold |
| PostgreSQL | Unreachable | Connection error | The engine cannot write decisions → **sends no ack** → messages stay in the queue (backpressure). No new decisions or actions are produced; existing blocks keep working in `ipset` with their TTL. The panel shows a read-only error | The queue is processed when the database returns |
| External intelligence API | Timeout, 5xx, 429 | Circuit breaker | `completeness=partial`, score from the remaining components | Circuit breaker half-open attempt |
| Action agent | Crashed | Oldest message in the `actions` queue > 30 s | Blocks are delayed; alert | Queue is processed after restart |
| Gateway / `ipset` | Command failed | Exit code | 3 retries (1, 2, 4 s); then `failed`, indicator `BLOCK_FAILED`, high-priority alert | Manual intervention; retry from the panel |
| Gateway | Restarted | Gateway boot id changed (reported by the gateway command receiver, ADR-019) | The `ipset` set is empty after the restart: blocks the database records as `BLOCKED` are not enforced. Until it reports "rules loaded" the gateway is not healthy and the services that depend on it wait | The action agent re-applies every unexpired block with its **remaining** TTL (`expires_at − now`); blocks already expired are moved to `EXPIRED`; an alert records the restart |
| Sensor | Stopped | Heartbeat stopped (90 s) | `OFFLINE`, alert | Automatically `ACTIVE` when the heartbeat returns |
| Panel | Crashed | Health check | The system keeps working autonomously; pending decisions wait until timeout | Restart |
| `policy.yaml` | Invalid | Validation error | Old policy kept, alert | File is fixed |
| Poison message | Cannot be parsed | Validation error | To the `*.dlq` queue after 3 attempts | DLQ counter on the panel; manual review |
| Sensor parser | A sensor log line is malformed or incomplete (not JSON, no source IP, no valid timestamp) | The parser returns `None` | The line is skipped, the agent keeps tailing, no event is published | Fix the parser or the honeypot; the original line stays in the sensor's own log |
| Clock skew | Sensor clock ahead | `timestamp` > receive time + 60 s | Event rejected, sensor warning | Sensor NTP configuration |

General rule: **Write first, then publish, ack last.** If a step fails no ack is sent; the message is redelivered and idempotency prevents double processing.

---

## 22. Observability

### 22.1 Log Format

All services produce single-line JSON logs (`shared/threatnet_shared/logging.py`):

```json
{"ts":"2026-10-05T03:12:45.101Z","level":"INFO","service":"engine","instance":"engine-a",
 "event_id":"b1c7…","decision_id":"7d10…","sensor_id":"ssh-01","ip":"203.0.113.7",
 "stage":"score","msg":"score computed","score":86,"policy_version":7,"duration_ms":4}
```

### 22.2 End-to-End Tracing (correlation)

- `RawEvent.event_id` is carried in every log line throughout the pipeline.
- `Decision.triggering_event_id` points to the event that triggered the decision.
- `BlockCommand.decision_id` links the action to the decision.
- Result: from a block, the chain event → enrichment → score → decision → action can be reconstructed backwards from both the database and the logs (NFR-08).

### 22.3 Timestamps (for latency measurement)

| Field | Written by | Meaning |
|---|---|---|
| `timestamp` | sensor agent | The moment the event happened on the sensor |
| `received_at` | engine | The moment the event reached the engine |
| `decided_at` | engine | The moment the decision was made. Stored as `Decision.created_at` (Section 10.4), set by the decision step, not by the database default |
| `executed_at` | action agent | The moment the `ipset` command completed successfully |

Detection→block time = `executed_at − timestamp` (first triggering event). Per stage: sensor→engine, inside the engine, engine→action.

### 22.4 Metrics (Prometheus, `/metrics`)

| Metric | Type | Labels |
|---|---|---|
| `threatnet_events_received_total` | counter | `sensor_type`, `zone`, `event_type` |
| `threatnet_pipeline_stage_seconds` | histogram | `stage` |
| `threatnet_detection_to_block_seconds` | histogram | — |
| `threatnet_queue_depth` | gauge | `queue` |
| `threatnet_provider_requests_total` | counter | `provider`, `status` |
| `threatnet_provider_quota_remaining` | gauge | `provider` |
| `threatnet_circuit_state` | gauge (0 closed, 1 half-open, 2 open) | `provider` |
| `threatnet_decisions_total` | counter | `outcome`, `zone` |
| `threatnet_sensors` | gauge | `status` |
| `threatnet_agent_buffer_bytes` | gauge | `sensor_id` |
| `threatnet_agent_dropped_events_total` | counter | `sensor_id`, `event_type` |
| `threatnet_policy_version` | gauge | — |

The panel's "System health" screen shows a summary of these metrics. **Prometheus and Grafana are mandatory (#12):** Prometheus scrapes every `/metrics` endpoint (`ops/prometheus.yml`), and Grafana has a provisioned dashboard for the quality scenarios (detection→block latency for QS-01, the pipeline time series without gaps for QS-06, queue depth for QS-12). The panel stays the analysts' tool; Grafana is the measurement and demo view.

### 22.5 Alerts

Queue depth > 5000, action delay > 30 s, circuit breaker open > 5 min, sensor `OFFLINE`, `BLOCK_FAILED`, a message landing in a DLQ, invalid policy, `user_id` mismatch, `ALERT` (internal zone), a sensor agent dropping buffered events (loss, Section 21; a rejected publish alone is not alerted). Info-level notifications on the same `alerts` exchange: `sensor_registered` and `sensor_recovered` (Section 12.3). Alerts are shown on the panel; there is no e-mail/Slack integration in the prototype.

---

## 23. Capacity Assumptions

| Parameter | Lab value | Design target |
|---|---|---|
| Number of sensors | 4 (2 SSH, 1 HTTP, 1 internal SSH) | 10 |
| Sustained event rate | < 10 events/s | 200 events/s |
| Peak event rate | Via load test | 1000 events/s, 60 s, lossless (the queue buffers) |
| Distinct public IPs per day | ~100 in replay mode | 10,000 |
| Event size | ~1 KB | ~1 KB |
| 30-day event storage | < 1 GB | about 500 GB at 200 events/s — retention or aggregation must be reconsidered in a real deployment |

**Quota calculation:** Assuming 10,000 distinct public IPs per day, AbuseIPDB's free daily quota is not enough. Therefore the tiered policy (Section 13.2) applies two filters: IPs with only `connection`/`http_probe` events are not queried externally, and results are cached for 6 hours. If the remaining demand exceeds the quota, the rate limiter returns `rate_limited` and the score is computed from internal data. This is reported as a finding that shows the need for a paid plan in a real deployment.

**Load test:** `attack-sim/load_gen.py` publishes synthetic `RawEvent`s directly to the queue (bypassing the honeypot); QS-12 is measured with it.

---

## 24. Diagrams (Mermaid)

### 24.1 Class diagram (core interfaces)

```mermaid
classDiagram
    class Normalizer {
        +normalize(raw, amqp_user_id) PipelineContext
    }
    class Filter {
        <<protocol>>
        +process(ctx) PipelineContext
    }
    class Pipeline {
        +run(ctx) PipelineContext
    }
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

    class ThreatIntelAdapter {
        <<abstract>>
        +name
        +cache_ttl_seconds
        +lookup(ip) ProviderResult
    }
    ThreatIntelAdapter <|-- AbuseIPDBAdapter
    ThreatIntelAdapter <|-- VirusTotalAdapter
    ThreatIntelAdapter <|-- GeoIPAdapter
    ThreatIntelAdapter <|-- MockAdapter
    Enricher o-- ThreatIntelAdapter
    Enricher --> ReputationCache
    Enricher --> RateLimiter
    Enricher --> CircuitBreaker

    class ScoringStrategy {
        <<protocol>>
        +name
        +score(ctx) ScoreBreakdown
    }
    ScoringStrategy <|.. WeightedScoringStrategy
    Scorer --> ScoringStrategy

    class Command {
        <<interface>>
        +execute()
        +undo()
    }
    Command <|.. BlockCommand
    BlockCommand --> FirewallAdapter
    class FirewallAdapter {
        <<interface>>
        +block(ip, ttl)
        +unblock(ip)
    }
    FirewallAdapter <|.. IpsetFirewallAdapter
    FirewallAdapter <|.. DryRunFirewallAdapter
```

The `Normalizer` is the entry stage: it turns a `RawEvent` into the `PipelineContext`, and its I/O goes through the five ports shown (Redis and PostgreSQL behind them, fakes in tests). Every later stage is a `Filter`. Persisting and publishing are done by the engine's message handler after the pipeline (ADR-008). Detailed target-design diagrams (engine, action agent, activity, indicator states) and the implementation status: [`docs/uml/logical-view.md`](/docs/uml/logical-view.md).

### 24.2 Sequence diagram — from brute-force to automatic block

```mermaid
sequenceDiagram
    participant Att as Attacker
    participant HP as SSH Honeypot
    participant SA as Sensor Agent
    participant MQ as RabbitMQ
    participant EN as Analysis Engine
    participant RC as Redis
    participant TI as AbuseIPDB
    participant DB as PostgreSQL
    participant AA as Action Agent
    participant GW as Gateway (ipset)
    participant UI as Panel

    Att->>HP: SSH login attempts
    HP->>SA: cowrie.json line
    SA->>MQ: RawEvent (login_failed)
    MQ->>EN: raw-events
    EN->>EN: Normalize + window counters
    EN->>RC: ti:abuseipdb:{ip} exists?
    alt Not in cache
        EN->>RC: Take token (rate limit)
        EN->>TI: GET /check
        TI-->>EN: abuseConfidenceScore
        EN->>RC: Write result to cache
    end
    EN->>EN: Compute score + policy
    EN->>DB: Decision + breakdown (transaction)
    EN->>MQ: decisions (publish) + actions (BlockCommand)
    EN->>MQ: ack
    MQ->>UI: Live decision (WebSocket)
    MQ->>AA: BlockCommand
    AA->>AA: Re-check whitelist
    AA->>GW: ipset add ip timeout 3600
    AA->>DB: Action + audit_log
    Att-xGW: Subsequent packets are dropped
```

The diagram above is the happy path. The failure paths of enrichment (tier 0, private IP, cache, circuit breaker, rate limiter, degraded mode) and of blocking (row lock, duplicate delivery, whitelist re-check, the ADR-020 retry rule, `BLOCK_FAILED`, expiry, gateway restart): [`docs/uml/sequence-enrichment-and-block.md`](/docs/uml/sequence-enrichment-and-block.md).

### 24.3 State diagram — threat indicator

```mermaid
stateDiagram-v2
    [*] --> Processing: first event of the IP
    state Processing {
        DETECTED --> ENRICHED
        ENRICHED --> SCORED
    }
    Processing --> MONITORING: score < 50, whitelisted or sensor not active
    Processing --> PENDING_APPROVAL: dmz, 50 ≤ score < 80
    Processing --> BLOCKED: dmz, score ≥ 80
    Processing --> ALERTED: internal zone
    PENDING_APPROVAL --> PENDING_APPROVAL: new event, score < 80 (score updated only)
    PENDING_APPROVAL --> BLOCKED: analyst approval or score ≥ 80
    PENDING_APPROVAL --> MONITORING: analyst rejection or timeout (no escalation)
    ALERTED --> ALERTED: new event (score updated only)
    ALERTED --> MONITORING: analyst closed
    BLOCKED --> BLOCKED: new event (score updated only)
    BLOCKED --> BLOCK_FAILED: gateway error, after 3 retries (5xx, 503, transport) or at once (4xx)
    BLOCK_FAILED --> BLOCKED: manual retry
    BLOCKED --> EXPIRED: TTL ended
    BLOCKED --> MONITORING: manual removal
    EXPIRED --> Processing: new event
    MONITORING --> Processing: new event
```

DETECTED, ENRICHED and SCORED are **transient**: one event is normalized, enriched, scored and decided in one pass, and the indicator is written only with the outcome; no committed row holds them (they stay in the enum, Section 18.2). The self-transitions are the "one open item per IP" rule of Section 13.4.

### 24.4 State diagram — sensor

```mermaid
stateDiagram-v2
    [*] --> QUARANTINED: first heartbeat
    QUARANTINED --> ACTIVE: administrator approval
    QUARANTINED --> REJECTED: administrator rejection
    ACTIVE --> OFFLINE: no heartbeat for 90 s
    OFFLINE --> ACTIVE: heartbeat received
    ACTIVE --> QUARANTINED: metadata changed
    ACTIVE --> DISABLED: administrator
    DISABLED --> ACTIVE: administrator
    OFFLINE --> QUARANTINED: metadata changed
    OFFLINE --> DISABLED: administrator
    ACTIVE --> REJECTED: administrator rejection
    OFFLINE --> REJECTED: administrator rejection
    DISABLED --> REJECTED: administrator rejection
    REJECTED --> [*]
```

A metadata change while `DISABLED` raises an alert but no transition (Section 12.3, step 2). `REJECTED` is terminal: a rejected `sensor_id` is never issued again.

Who makes each transition, its side effects (alert, audit row, write-through status cache, credential revocation) and the cases this diagram does not define: [`docs/uml/sensor-state.md`](/docs/uml/sensor-state.md).

---

## 25. Optional `auth_log` Sensor

**Status:** Phase 2, only after the core flow works (week 10).

- A realistic "production server" container (OpenSSH) is added to `dmz_net`; `/var/log/auth.log` is attached to a sensor agent.
- `authlog_parser.py` converts `Failed password` and `Invalid user` lines into `login_failed` events.
- `sensor_type = auth_log`, `source_confidence = 0.5`.
- **No pipeline code changes**; only a new parser + configuration. This is the live proof of the extensibility claim.
- Scenario to show: an IP that only mistypes a password on the real server reaches at most `MONITOR`/`PENDING`; if the same IP also touches a honeypot → `AUTO_BLOCK`.

---

## 26. Quality Scenarios and Measurement

Each scenario uses the SEI format: **source → stimulus → environment → response → response measure**.

| No | NFR | Stimulus and environment | Expected response and measure | How it is measured |
|---|---|---|---|---|
| QS-01 | NFR-01 | Under normal load, the attacker brute-forces 3 sensors | Mean detection→block < 10 s, p95 < 15 s | `attack-sim/latency_test.sh`, 20 runs, `threatnet_detection_to_block_seconds` |
| QS-02 | NFR-02 | While under attack, both engine instances are stopped for 5 min, 500 events are produced | 500/500 events processed | Count in the `events` table |
| QS-03 | NFR-03 | Heavy attack from a whitelisted IP; also heavy failed logins coming only from `auth_log` | 0 blocks; `auth_log`-only IP at most `PENDING_APPROVAL` | `actions` table |
| QS-04 | NFR-04 | The number of sensors is raised from 3 to 10 | No code change; after all sensors are `ACTIVE` their events are processed | Empty `git diff`, `threatnet_sensors` |
| QS-05 | NFR-05 | A new intelligence adapter is added | Changed files: new class + test + `ENABLED_PROVIDERS` | `git diff --stat` |
| QS-06 | NFR-06 | While under attack, a new sensor type is added, `policy.yaml` is updated and the engine is rolled out | Event loss 0; processing interruption 0 (at every moment at least one engine instance is consuming) | Event count, no gap in the `threatnet_pipeline_stage_seconds` time series |
| QS-07 | NFR-07 | The mock API returns 500 | The pipeline continues, `completeness=partial`, circuit breaker `OPEN` visible on the panel | Panel, metric |
| QS-08 | NFR-08 | A randomly selected block | The chain event → enrichment → score breakdown → policy version → action can be traced from the panel | Manual inspection |
| QS-09 | NFR-09 | A sensor without credentials, or a quarantined one, injects heavy fake events | 0 blocks; unauthorized connection rejected; quarantined events `MONITOR` | `tests/security/test_rogue_sensor.py` |
| QS-10 | NFR-10 | (a) SYN-only scan with a spoofed source IP, (b) a single connection from an IP with reputation 100 | Neither becomes `AUTO_BLOCK` | `tests/security/test_spoof_and_reputation.py` |
| QS-11 | NFR-11 | Search the system for passwords | No plaintext password in the database, logs or queues (the sensor-local honeypot log, which is parser input, is excepted, Section 20.2) | `grep` with a known password + DB query |
| QS-12 | NFR-12 | `load_gen.py` publishes 1000 events/s for 60 s | Loss 0; queue depth returns to zero afterwards | Metrics |

Results are reported as tables and charts under `docs/quality/`; if a measured value misses the target, it is added to the ATAM risk list as a **finding**, not hidden.

---

## 27. ATAM Analysis

### 27.1 Business Goals

1. Provide baseline protection outside working hours without human intervention.
2. Explainable automation that analysts can trust.
3. Do not disrupt the organization's own services.
4. New sensors can be added without interruption.

### 27.2 Utility Tree

Importance and difficulty: **H**igh, **M**edium, **L**ow. (H,H) scenarios are the most critical points of the architecture.

| Quality attribute | Refinement | Scenario | (Importance, Difficulty) |
|---|---|---|---|
| Performance | Latency | QS-01 detection→block < 10 s | (H, M) |
| Performance | Throughput | QS-12 peak load | (M, M) |
| Availability | Component failure | QS-02 no loss while the engine is down | (H, L) |
| Availability | External dependency | QS-07 external API failure | (H, L) |
| Availability | During change | QS-06 uninterrupted evolution | (M, H) |
| Correctness | False positives | QS-03 whitelist and `auth_log` | (H, L) |
| Security | Integrity | QS-09 fake sensor | (H, M) |
| Security | Integrity | QS-10 spoofing and reputation poisoning | (H, M) |
| Modifiability | New sensor | QS-04 | (H, L) |
| Modifiability | New source | QS-05 | (M, L) |
| Traceability | Audit | QS-08 | (H, L) |
| Privacy | Personal data | QS-11 | (M, L) |

### 27.3 Sensitivity Points

Parameters where a small change noticeably affects a quality attribute:

| Point | Affected attribute |
|---|---|
| `auto_block_threshold` (80) | Performance, correctness |
| Scoring weights | Correctness |
| Window length (600 s) | Correctness, memory |
| Cache TTLs | Quota, freshness |
| VirusTotal tiering band (20–79) | Quota, correctness |
| Heartbeat timeout (90 s) | Perceived availability, false alerts |
| `prefetch_count` | Throughput, latency |

### 27.4 Trade-off Points

Decisions that affect more than one quality attribute in opposite directions:

| Decision | Gained | Lost | ADR |
|---|---|---|---|
| Threshold value | Higher threshold → correctness | Speed (more decisions go to approval) | ADR-004 |
| Central analysis | Consistent score, simplicity | Single point of failure (mitigated with two instances) | ADR-001, 012 |
| Cache TTL | Quota | Freshness | ADR-006 |
| VirusTotal tiering | Quota | Second opinion | ADR-006 |
| Quarantine | Security | Onboarding speed of a new sensor | ADR-009 |
| Zone-based action | Right type of response | No automation in the internal network | ADR-010 |
| Queue overflow policy | System stability | Risk of event loss under overload (if the agent buffer fills up) | ADR-016 |
| `source_confidence` | Protection against false positives | The secondary sensor is ineffective on its own | ADR-017 |

### 27.5 Risks, Non-risks, Risk Themes

- **Risks:** R-01 a single compromised sensor raising a legitimate IP with high reputation to `PENDING` (T-02); R-02 complexity of gateway routing in Docker; R-03 the free API quota being insufficient at real volume; R-04 the broker and database being single instances.
- **Non-risks:** Engine failure (two instances + durable queue); external API failure (circuit breaker); whitelist violation (double check).
- **Risk theme:** The system's reliability depends on **single infrastructure components** and **external service quotas**. Both are deliberate prototype constraints and are on the production roadmap.

---

## 28. Traceability Matrix

Which component satisfies each requirement, which decision justifies it, which pattern implements it and which test verifies it. When a new requirement is added, no PR is merged without updating this table.

| Requirement | Component(s) | ADR | Pattern | Verification |
|---|---|---|---|---|
| FR-01 | honeypots, sensor-agent parsers | 013 | Adapter (parser) | `tests/contract/test_parsers.py`, `tests/contract/test_cowrie_parser.py`, `tests/contract/test_http_parser.py`, `tests/unit/test_http_honeypot.py`, `tests/unit/test_http_classify.py` |
| FR-02 | sensor-agent `buffer.py` | 002, 016 | Publish-Subscribe | `tests/integration/test_agent_buffer.py` |
| FR-03 | sensor-agent `heartbeat.py`, engine `registry/` | 009 | — | `tests/integration/test_registry.py` |
| FR-04 | engine `registry/`, normalizer | 009 | — | QS-09 |
| FR-05 | engine `normalize/`, `shared/` schemas, engine `main.py` | 013 | Pipes and Filters | `tests/unit/test_normalizer.py`, `tests/unit/test_engine_handle.py`, `tests/contract/test_schemas.py`, `tests/integration/test_engine_broker.py` (invalid message → DLQ) |
| FR-06 | engine `enrich/adapters/` | 006 | Adapter, Factory | `tests/unit/test_private_ip_never_external.py` |
| FR-07 | `cache.py`, `rate_limiter.py`, `circuit_breaker.py` | 006 | Cache-Aside, Circuit Breaker | `tests/unit/test_circuit_breaker.py`, QS-07 |
| FR-08 | engine `score/` | 004, 017 | Strategy | `tests/unit/test_weighted_scoring.py` |
| FR-09 | engine `decide/policy.py` | 004, 010 | — | `tests/unit/test_policy.py` |
| FR-10 | policy, action-agent | 004 | — | QS-03 |
| FR-11 | action-agent, gateway, `BlockCommand` schema | 005 | Command | `tests/integration/test_ttl.py`, `tests/contract/test_schemas.py` (BLOCK requires a TTL) |
| FR-12 | panel backend | 004 | Command | `tests/e2e/test_approval_flow.py` |
| FR-13 | panel | 015 | Observer | NFR-13 user test |
| FR-14 | persistence `audit_log` | 014 | — | `tests/integration/test_audit_chain.py` |
| FR-15 | engine `config/` | 011 | — | `tests/unit/test_policy_config.py`, `tests/integration/test_policy_reload.py` |
| FR-16 | policy `zone_rules` | 010 | — | `tests/e2e/test_internal_zone_alert.py` |
| FR-17 | engine `registry/` | 009 | — | `tests/integration/test_sensor_offline.py` |
| FR-18 | attack-sim replay | 006 | — | Demo step 7 |
| FR-19 | `authlog_parser.py` | 013, 017 | Adapter | `tests/contract/test_authlog_parser.py`, QS-03 (`tests/security/test_authlog_never_blocks.py`) |
| NFR-01 | whole pipeline | 002, 003, 008 | — | QS-01 |
| NFR-02 | RabbitMQ, engine | 002, 012 | — | QS-02 |
| NFR-04 | sensor-agent, registry | 009, 013 | Publish-Subscribe | QS-04 |
| NFR-05 | adapter factory | 006 | Adapter, Factory | QS-05 |
| NFR-06 | engine, registry, config | 011, 012, 013 | — | QS-06 |
| NFR-07 | enrich | 006 | Circuit Breaker | QS-07 |
| NFR-08 | persistence, logging | 014 | — | QS-08, `tests/integration/test_engine_broker.py` (`BlockCommand.decision_id` → decision) |
| NFR-09 | registry, RabbitMQ permissions | 009 | — | QS-09, `tests/unit/test_engine_handle.py` (impersonation), `tests/integration/test_engine_broker.py` (broker `user_id` and topic permissions, T-01, T-12) |
| NFR-10 | scoring | 017 | Strategy | QS-10 (`tests/security/test_spoof_and_reputation.py`) |
| NFR-11 | sensor-agent `masking.py` | — | — | QS-11 (`tests/security/test_no_plaintext_password.py`) |
| NFR-12 | RabbitMQ, engine | 003, 012, 016 | — | QS-12 |

---

## 29. Test Strategy

| Level | Scope | Tools | When it runs | Target |
|---|---|---|---|---|
| Unit | Pure logic: scoring, policy, parsers, normalizer, circuit breaker (with a fake clock), rate limiter, masking | pytest | Every commit / PR | ≥ 70% coverage in core modules |
| Contract | Schemas: every parser output and every published message is validated against `shared/json_schema/`; golden files (real Cowrie log samples → expected `RawEvent`) | pytest, jsonschema | Every PR | All parsers and message types |
| Integration | Engine + real RabbitMQ/Redis/PostgreSQL; external APIs mocked | pytest, CI services | Every PR and on merge to `main` | Main flows |
| End-to-end | Whole system + `attack-sim` scenarios | docker compose, bash | Weekly and before the demo | All quality scenarios (Section 26) |
| Security | Fake sensor, spoofing, reputation poisoning, unauthorized panel access, plaintext password search | pytest | Every PR and on merge to `main` | QS-09, QS-10, QS-11, T-01…T-12 |
| Load | `load_gen.py` | Python | Week 11 | QS-12 |

Rules:
- Tests **do not go to the internet**; external APIs are mocked with `respx`.
- Time-dependent logic (TTL, circuit breaker, windows) is tested with an injectable clock (`Clock` interface); no `sleep`.
- Every bug fix comes with a test that reproduces the bug.
- Fixtures live under `tests/fixtures/`; fixtures containing real API keys are forbidden.
- Integration tests reach real services only through `TEST_DATABASE_URL`, `TEST_REDIS_URL`, `TEST_RABBITMQ_URL` and `TEST_RABBITMQ_MGMT_URL`, and skip when they are unset. They create roles and users and flush data, so these variables point to **disposable** services only (the CI services in `.github/workflows/ci.yml`), never to the lab stack.

---

## 30. Development Process

### 30.1 Git Workflow

- The `main` branch is always in a working state.
- Short-lived branches: `feat/<area>-<short-description>`, `fix/...`, `docs/...`, `adr/ADR-0XX-...`.
- Commit messages: Conventional Commits (`feat(engine): add virustotal adapter`).
- Every PR is reviewed by at least one other member. Changes to `shared/`, `policy/` and `docs/adr/` require the team lead's approval via `CODEOWNERS`.
- The PR description contains the related requirement (`FR-xx`/`NFR-xx`) and the ADR number if any.

### 30.2 Definition of Done

- [ ] The code satisfies the related requirement and the traceability matrix is current
- [ ] Unit and, where needed, contract/integration tests are written and passing
- [ ] `ruff`, `black --check`, `mypy` are clean
- [ ] Section 17 updated if there is new configuration
- [ ] Section 21 updated if there is a new failure case
- [ ] ADR written / updated if there is architectural impact
- [ ] UML diagrams updated if affected
- [ ] Secret scan is clean

### 30.3 Makefile Targets

| Command | Job |
|---|---|
| `make up` / `make down` | Start / stop the whole system |
| `make logs SERVICE=engine-a` | Follow logs |
| `make test` | Unit + contract tests |
| `make test-all` | Including integration + security |
| `make lint` | ruff, black, mypy |
| `make sensor-add NAME= TYPE= ZONE=` | Issue sensor credentials |
| `make sensor-revoke NAME=` | Revoke credentials |
| `make engine-rollout` | Rolling update of the engine (Section 18.3) |
| `make policy-reload` | Publish a `config.reload` message |
| `make attack SCENARIO=bruteforce` | Run an attack scenario |
| `make quality` | Measure all quality scenarios, write to `docs/quality/` |
| `make demo` | Reset and prepare the demo environment |
| `make audit-verify` | Verify the audit log hash chain |
| `make schemas` | Regenerate the JSON Schema files after a `schemas.py` change |
| `make lab-setup` | Create the broker users and register the lab sensors as approved |
| `make watch` | Print the engine's decisions and alerts live |
| `make demo-attack` | Run the brute-force scenario (and an insider contact) against the broker |

### 30.4 CI (`.github/workflows/ci.yml`)

Every PR and every push to `main`: lint → type check → unit → contract → gitleaks, then integration and security tests against disposable PostgreSQL, Redis and RabbitMQ services. Running them on PRs means a change is tested against real services before it is merged, not after.

---

## 31. Demo Scenario (about 12 minutes)

| Time | Step | What is shown | What is proven |
|---|---|---|---|
| 00:00 | Opening | One-sentence problem statement | — |
| 01:00 | Architecture | C4 container diagram, event flow | Section 7 |
| 02:00 | System health | 4 sensors `ACTIVE`, two engine instances, queues empty | — |
| 02:30 | Brute-force | The attacker attacks an SSH honeypot; the score rises, first `PENDING_APPROVAL`, then `AUTO_BLOCK` when it touches the second and third sensors; detection→block time on screen | QS-01, FR-09 |
| 04:30 | Rationale | Open the block: score breakdown, policy version, event timeline | QS-08 |
| 05:30 | Analyst approval | A medium-score IP is approved from the panel | UC-03 |
| 06:00 | Whitelist | Attack from a whitelisted IP → recorded, not blocked | QS-03 |
| 06:45 | External service failure | Mock API returns 500; circuit breaker `OPEN`, pipeline continues | QS-07 |
| 07:30 | Replay mode | Public IP enrichment with a real AbuseIPDB lookup | FR-18 |
| 08:15 | Uninterrupted evolution | While the attack continues a new sensor type starts → quarantine → approval; `policy.yaml` is updated; `make engine-rollout`; event counter shows no loss | QS-06 |
| 10:15 | Internal network | An insider touches the internal honeypot → `ALERT`, no block, and why | FR-16, ADR-010 |
| 11:00 | TTL | A short-TTL block is lifted automatically | FR-11 |
| 11:30 | Closing | Three main trade-offs and known limits | Section 27 |

**Preparation:** A clean environment with `make demo`; a policy version with TTL set to 60 s for the TTL demo; the replay IP list is refreshed the day before (#13) and must not be cached beforehand.
**Plan B:** The whole demo is recorded on screen in advance; if the live environment causes trouble, switch to the recording.

---

## 32. Comparison with Alternative Solutions

This project does not aim to compete with commercial or open-source products but to justify architectural decisions. Still, the evaluated alternatives and the differences:

| Solution | Approach | Similarity | Difference of this project |
|---|---|---|---|
| Fail2ban | Local blocking on a single server based on log patterns | Log-based automatic blocking | Distributed sensors, central score, external reputation, tiered and explainable decisions |
| CrowdSec | Log analysis + community-based blocklist + bouncer components | Automatic blocking, intelligence sharing | Primary signal is honeypots (low false positives), zone-aware policy, analyst approval tier |
| T-Pot | Multi-honeypot platform and visualization | Honeypot-based data collection | Automatic decision and blocking pipeline |
| Commercial deception products (e.g. Thinkst Canary) | Traps placed in the internal network, alert-focused | Detection with internal honeypots | Open architecture, external reputation enrichment, automatic blocking at the perimeter |
| SIEM + SOAR (e.g. Wazuh, commercial SIEMs) | General-purpose log collection and automation playbooks | Automated response | Narrow and focused scope; a single high-fidelity signal type; lightweight setup |

This table is also used as a source for the "considered alternatives" sections of ADR-001 and ADR-004.

---

## 33. Team Roles (suggested for 4 people)

| Role | Code responsibility | Document responsibility | ADRs | Diagrams |
|---|---|---|---|---|
| **1. Architect / Team lead** | Engine skeleton, scoring, decision, `config/` hot reload, `shared/` schemas | Requirements, ATAM, traceability matrix, stakeholders | 001, 004, 008, 010, 011, 017 | Class, activity, indicator state diagram, C4 |
| **2. Infrastructure and sensors** | Docker networks, gateway/ipset, sensor-agent core (publisher, buffer, heartbeat), registry, broker users and TLS, rolling update | Topology, evolution, capacity | 002, 003, 009, 012, 016, 019 | Deployment, component, sensor state diagram |
| **3. Enrichment, data and security** | Adapters, cache, rate limiter, circuit breaker, PostgreSQL schema, audit chain, action agent, masking | STRIDE, data protection, failure modes | 005, 006, 007, 014 | Sequence (enrichment and blocking) |
| **4. Panel, observability, testing and demo** | Panel backend/frontend, WebSocket, metrics, `attack-sim`, load test, quality measurements | Use cases, test strategy, demo scenario | 015 | Use case, sequence (analyst approval) |
| **5. Honeypots and security tests** | Cowrie configuration, HTTP honeypot, internal honeypot, their parsers (`http_parser.py`, `authlog_parser.py`), `auth_log` sensor, security tests (`tests/security/`) | Internal honeypot decision | 013 | — |

Rules: Each member writes the ADRs and UML for their own area; the lead checks consistency. Each member reviews PRs in at least one other member's area (knowledge spreading, "bus factor").

**In a 3-person team:** the panel part of role 4 goes to role 1, the test/demo part to role 3. **In a 5-person team (this team):** Role 5 above takes the honeypots and their parsers from role 2 and the security tests from role 3. The boundary with role 2 is the `RawEvent` a parser produces (ADR-013); role 2 publishes it. Quality measurements stay with role 4.

---

## 34. Rules for AI Agents

These rules are binding for both human developers and AI coding agents.

1. **Scope:** Do not add any feature that is on the "Out of Scope" list in `PROJECT_PLAN.md` (antivirus, malware analysis, general traffic/anomaly analysis, internal network isolation). If unsure, don't add it — ask.
2. **Schemas are sacred:** Do not define data models outside `shared/threatnet_shared/schemas.py`. Schema change = ADR + `schema_version` increment.
3. **Follow the patterns:** New intelligence source → new `ThreatIntelAdapter`. New scoring → new `ScoringStrategy`. New firewall → new `FirewallAdapter`. Do not bury special cases (if-else) inside existing pipeline steps.
4. **Secrets:** Never write API keys into code, tests, logs or commits. Environment variables only (`ABUSEIPDB_API_KEY`, `VT_API_KEY`).
5. **Private IPs never leave:** No IP with `ip_class != "public"` is sent to an external API.
6. **The pipeline never blocks:** External calls have timeouts (3 s), circuit breakers and rate limits. A provider failure never causes event loss or stops the pipeline.
7. **Idempotency:** Every consumer assumes it may receive the same message twice.
8. **Traceability:** Every decision is recorded with its `breakdown`, every action with its `actor`. Never write UPDATE/DELETE on `audit_log`.
9. **Configuration:** Thresholds, weights and TTLs live in `policy.yaml`. No magic numbers in code.
10. **Testing:** Unit tests for every new adapter/strategy/filter. External APIs are mocked in tests; tests never go to the internet.
11. **Code style:** Python 3.12, type hints mandatory, `ruff` + `black`, async I/O (`aio-pika`, `redis.asyncio`, `httpx`).
12. **Nothing outside the lab:** Attack simulation scripts target only hosts inside `attacker_net`. Do not write scanning/attack code against any system on the real internet.
13. **If an architecture decision is needed:** Open a draft ADR under `docs/adr/` and notify the team before writing the code.
14. **Zone and sensor status come from the registry:** `sensor_zone` and `sensor_status` are always read from the sensor registry; the claim inside an event is never trusted.
15. **No plaintext passwords:** The password field is carried only as `password_masked`, `password_hmac`, `password_length`. Real passwords are never written to logs, tests or fixtures.
16. **Failures follow Section 21:** If you discover a failure case not in the table, add it to the table first, then code it.
17. **Logs are JSON and correlated:** Use the logger in `shared`; the `event_id` / `decision_id` / `command_id` context is on every log line. `print` is forbidden.
18. **Code is not hot-loaded:** No dynamic module loading, `eval`/`exec` or downloading plugins at runtime. Behavior change = `policy.yaml`; code change = rolling update.
19. **Schema changes are additive only:** No removing, renaming or changing the meaning of fields (Section 18.2).
20. **Traceability matrix:** Section 28 is updated when a new requirement or test is added.
21. **Definition of done:** Work is not done until the checklist in Section 30.2 is complete.

---

## 35. ADR Template and List

`docs/adr/ADR-00X-short-title.md`

```markdown
# ADR-00X: <Decision title>

- **Status:** Proposed | Accepted | Superseded by ADR-00Y
- **Date:** YYYY-MM-DD
- **Decision owner:** <name>

## Context
What problem, which quality-attribute pressure, which constraint?

## Considered Alternatives
1. <Alternative A> — pros / cons
2. <Alternative B> — pros / cons

## Decision
What was chosen and a one-sentence rationale.

## Consequences
- Positive: ...
- Negative / accepted trade-off: ...
- Affected quality attributes: ...
- Condition for revisiting the decision: ...
```
### 35.1 ADR List

| No | Decision | Considered alternatives | Owner |
|---|---|---|---|
| ADR-001 | Distributed sensors + central analysis topology | Fully P2P network, local analysis on every node | Role 1 |
| ADR-002 | Event-driven asynchronous communication | Synchronous REST calls | Role 2 |
| ADR-003 | RabbitMQ as message broker | Kafka, MQTT | Role 2 |
| ADR-004 | Three-tier decision policy (automatic / approved / monitor) | Fully automatic, fully manual | Role 1 |
| ADR-005 | Time-limited (TTL) and increasing blocking via `ipset` timeout | Permanent blocking, application-side timer | Role 3 |
| ADR-006 | Tiered enrichment, cache, rate limiter, circuit breaker | Querying all sources directly on every event | Role 3 |
| ADR-007 | STIX 2.1-compatible indicator export, custom internal event schema | Full STIX everywhere, fully custom format | Role 3 |
| ADR-008 | Modular monolith analysis engine | A separate microservice per pipeline step | Role 1 |
| ADR-009 | Sensors self-register and start in quarantine | Automatic trust, fully manual static registration | Role 2 |
| ADR-010 | Action determined by sensor zone (`internal` → `ALERT`) | Single policy, perimeter block for internal detections too | Role 1 |
| ADR-011 | Policy hot-reloaded, code rolled out | Dynamic plugin loading, restart on every change | Role 1 |
| ADR-012 | Stateless engine, two instances, competing consumers | Single instance, in-memory state | Role 2 |
| ADR-013 | Normalization at the edge (in the sensor agent) | Central normalization | Role 5 |
| ADR-014 | Audit log: INSERT-only permission + hash chain | Ordinary table, external WORM storage | Role 3 |
| ADR-015 | Panel frontend technology | React, HTMX | Role 4 |
| ADR-016 | Queue length limit + `reject-publish` + agent buffer | Unbounded queue, `drop-head` | Role 2 |
| ADR-017 | Source-based confidence factor (`source_confidence`) | Equal weight for all sensors, processing the secondary sensor in a separate pipeline | Role 1 |
| ADR-018 | `total` and `repeat_offender_bonus` in the score breakdown | Recompute in the panel, free-form explanation steps | Role 1 |
| ADR-019 | Gateway container routing with ipset enforcement | Host DOCKER-USER chain | Role 2 |
| ADR-020 | Action agent → gateway command channel (HTTP receiver on `mgmt_net`) | Shared network namespace, commands over RabbitMQ | Role 3 |

---

## 36. Open Decisions (to be settled as a team)

- [x] Frontend: React or HTMX? (ADR-015) **Decided (ADR-015, accepted):** HTMX with server-rendered HTML (Jinja2). The team has strong HTMX experience, the panel is mostly tables, forms and one live list, Grafana covers the charts, and it keeps auth, CSRF and tests in Python.
- [x] Gateway routing or the `DOCKER-USER` chain? (to be tried and decided in the first week) **Decided (#6):** gateway container, ADR-019 (Proposed until re-run on Linux/macOS).
- [x] Will the threshold values (80/50) be tuned after lab tests? If so, ADR-004 is updated. **Decided (ADR-004, accepted):** keep 80/50, derived from what the score can reach; re-evaluate once after QS-01/QS-03 (week 11).
- [x] Source of the public malicious IP list for replay demo mode. **Decided (#13):** blocklist.de SSH list, refreshed before the demo, not committed; benign resolvers as controls (Section 13.2).
- [x] Approval timeout (currently 4 hours), and whether to escalate to an automatic block instead of `MONITORING` on timeout. **Decided (#10):** keep 240 minutes → `MONITORING`, no escalation; escalating would turn the approval tier into a delayed automatic block and undo ADR-004. The value stays in `policy.yaml` (shortened for the demo).
- [ ] Queue length limit and agent buffer size (ADR-016) to be finalized after the load test.
- [x] Are the retention periods (Section 20.3) sufficient for the course, or will they be simplified? **Decided (#11):** keep the periods, configurable; the audit archive is manual (Section 20.3).
- [x] Is Prometheus mandatory, or is the panel's health screen enough? **Decided (#12):** Prometheus and Grafana are mandatory (Section 22.4).
- [x] Cowrie for the internal honeypot, or a different service (e.g. fake SMB)? **Decided (team lead, 2026-10-27, #9):** a second Cowrie instance for `ssh-int-01` (`honeypot_ssh`, zone `internal`) with its **own persona**, different from the DMZ honeypots (Section 9.2: an attractive internal name such as `db-backup-02`). Fake SMB is future work, because a new `sensor_type` needs a schema change and an ADR (Section 10.1, Rule 2).
- [x] Location of `mock_reputation.json`: Section 13.2 says `engine/.../adapters/`, Section 17.1 says `/etc/threatnet/`. The skeleton keeps it under `policy/` and mounts it at `/etc/threatnet/`; should 13.2 be corrected accordingly? **Decided (#7):** keep it in `policy/`; Section 13.2 corrected.
- [x] `decided_at`: Section 22.3 requires it for latency measurement, but the `Decision` schema in Section 10.4 only has `created_at`. Is `created_at` treated as `decided_at`, or is a field added (requires an ADR)? **Decided (#8):** `created_at` is the decision time; no schema change.
- [x] Will ADR-018 (`ScoreBreakdown` fields) be accepted? **Decided:** accepted 2026-10-22; `total == score` enforced in the schema.
- [x] Plaintext password in the sensor-local log (#43): Section 20.2 masks in the sensor agent, and the HMAC key exists only there, so the log a honeypot writes (`cowrie.json`, the HTTP honeypot access log) still carries the real password. QS-11 says "no plaintext password in the database, logs or queues". Is the sensor-local log accepted as parser input (current implementation: shared volume with the agent only, never shipped), or must the honeypot mask earlier (the HMAC key would then have to exist on the honeypot as well)? **Decided (team lead, 2026-10-24):** accepted as parser input on an agent-only volume; Sections 20.2 and 26 (QS-11) updated.
