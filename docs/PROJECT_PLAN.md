# Distributed and Autonomous Threat Intelligence Network — Project Plan (v2.0)

> **What does this document cover?** Project scope, boundaries, schedule and risks.
> **For technical detail:** `PROJECT_SPEC.md` is the single source of truth. In case of conflict, the specification prevails.
> **Version note:** v2.0 is aligned with specification 2.0 (sensor zones, sensor registry and quarantine, hot policy reload, uninterrupted evolution, system security and data protection added).

## Contents

- [PART A — Project Scope](#part-a--project-scope)
- [PART B — Project Plan](#part-b--project-plan)

---

## PART A — Project Scope

### 1. Purpose and Core Problem

Today, automated scanners and botnets can scan networks and attempt vulnerability exploitation within minutes. In traditional security infrastructure (signature-based IDS/IPS, static firewall rules), however, detecting and blocking a new threat source usually depends on an analyst reviewing an alert. Outside working hours this can take hours, and the attacker can complete reconnaissance and exploitation in that window.

The goal of this project is to detect attackers at first contact through decoy services (honeypots) placed at different points of the network, enrich the collected data with external threat intelligence sources to produce a confidence score, and, depending on that score, take an action that is automatic, analyst-approved, or alert-only.

Since honeypots are services that legitimate users are not expected to access, every interaction with them is considered highly likely malicious; this keeps the false-positive rate low compared to classic anomaly detection. The system aims to reduce the time between detection and response to the order of seconds.

### 2. In Scope

- **Distributed sensor layer:** Lightweight honeypot sensors (SSH, HTTP) placed in the DMZ and internal network zones collect interaction data such as source IP, time, target port, attempted credentials and commands. Passwords are masked at the sensor and never transported in plaintext.
- **Sensor registration and health tracking:** Sensors announce themselves with periodic heartbeats. A new sensor, or one whose metadata changed, starts in **quarantine** and does not affect decisions until an administrator approves it. An offline alert is raised for a sensor whose heartbeat stops.
- **Asynchronous event delivery:** Events are delivered to the central analysis engine through a message broker. Events are not lost even if the engine is unreachable; if the broker is unreachable, the sensor agent buffers events on local disk.
- **Enrichment:** Public IP addresses are looked up in a tiered way in external threat intelligence sources (AbuseIPDB, VirusTotal). Results are cached; calls are protected by a rate limiter and a circuit breaker. Private IPs are never sent out.
- **Confidence score and decision:** The severity of the honeypot interaction, external reputation data and the number of distinct sensors that saw the IP are combined into a 0–100 score with a component breakdown.
- **Zone-aware tiered response:** In the DMZ, if the score is above the high threshold the IP is automatically blocked on the perimeter firewall for a limited time (TTL, increasing on repeat); in the middle band it is sent for analyst approval; if low it is monitored. For internal-network detections a high-priority alert is produced instead of a block. Whitelisted addresses are never blocked under any condition.
- **Analyst panel:** Live event stream, decision rationale and score breakdown, approval queue, active blocks, sensor management, alerts and system health.
- **Traceability:** All automatic and manual actions are written to an immutable (append-only, hash-chained) audit log. Every decision carries the policy version it was made with.
- **Uninterrupted evolution:** Policy configuration is loaded without restarting the system; the analysis engine is updated with rolling updates. Adding a new sensor does not require stopping any component.

### 3. Out of Scope

- The system is not an antivirus or EDR solution; it does not detect or clean malware on endpoints.
- It does not reverse-engineer malware; for files uploaded to a honeypot it only records the URL and hash.
- It does not perform general network traffic analysis or anomaly detection. The primary signal is honeypot interaction; optionally, events from defined log sources (a real server's authentication log) may be used as a **low-weight secondary signal**.
- It does not patch application vulnerabilities; it only identifies the sources of scanning and exploitation attempts looking for them.
- Isolating internal machines (NAC, micro-segmentation) is out of scope; automatic actions are limited to the perimeter firewall. For internal detections the system raises an alert and a human responds.
- Multi-tenancy and cross-organization intelligence sharing are not in this version; they are proposed as future work.
- Machine-learning-based scoring is out of scope; scoring is an explainable weighted model managed through configuration.

### 4. Target Audience and Stakeholders

| Stakeholder | Role | Main concern |
|---|---|---|
| CISO / IT manager | Economic buyer | After-hours protection, cost, reportable risk |
| SOC analyst | End user | Alert fatigue, being able to trust automation |
| Network / system administrator | Operator | A wrong block interrupting service, reversibility |
| Compliance / KVKK (Turkish Personal Data Protection Law) officer | Auditor | Personal data, retention periods |

Target organization profiles: internet-facing infrastructure under constant scanning and brute-force attacks; SOC teams that want to automate triage; mid-sized organizations without 24/7 analyst staff (universities, municipalities, hospitals, SMEs). In the future, managed security service providers (MSSPs) are a natural use case.

### 5. Assumptions and Constraints

- The prototype uses a perimeter gateway simulated with Linux `iptables` + `ipset` instead of a real enterprise firewall.
- The lab environment consists of four Docker networks: attacker, DMZ, internal and management.
- Since attacker containers use private IPs, external intelligence APIs return no meaningful data for lab IPs; a mock reputation source is used for them. Real API integration is shown in a separate "replay" demo mode.
- Free tiers of external APIs are used, so quotas are limited; caching and tiered querying are mandatory.
- Attack traffic is generated with simulation tools in an isolated lab; no internet-facing honeypot is run.
- The analysis engine is stateless and runs as two instances. The message broker, database and cache are single instances in the prototype; updating them without interruption (clustering) is out of scope.

### 6. Success Criteria (Quality Scenarios)

Measurement methods and acceptance criteria are in Section 26 of the specification.

| No | Quality attribute | Target |
|---|---|---|
| QS-01 | Performance | Detection→block mean < 10 s, p95 < 15 s |
| QS-02 | Fault tolerance | Zero event loss while the engine is down for 5 min |
| QS-03 | Correctness | Zero blocks on the whitelist; the secondary signal alone never produces an automatic block |
| QS-04 | Scalability | Sensors 3 → 10, no code change |
| QS-05 | Extensibility | New intelligence source only through a new adapter class |
| QS-06 | Availability during change | Zero loss and interruption while adding a sensor and updating the engine under attack |
| QS-07 | External dependency resilience | If an external service fails, the pipeline does not stop |
| QS-08 | Traceability | Every block is traceable back from action to event |
| QS-09 | Security | An unauthorized / quarantined sensor cannot cause a block decision |
| QS-10 | Security | A single connection event or bad reputation alone does not produce a block |
| QS-11 | Privacy | No plaintext password exists in the system |
| QS-12 | Capacity | 1000 events/s for 60 s without loss |

---

## PART B — Project Plan

### 1. Architecture Overview

The system is designed with an event-driven architecture as distributed sensors and a central analysis pipeline:

1. **Sensor nodes:** Cowrie (SSH), a simple HTTP honeypot and an internal-network honeypot; each paired with a lightweight agent that converts events to the common schema, buffers them and sends heartbeats (normalization happens at the edge).
2. **Message broker:** RabbitMQ; `raw-events`, `sensor-heartbeats`, `actions` queues and decision/alert/configuration exchanges.
3. **Analysis engine (two instances, stateless):** Normalization → Enrichment → Scoring → Decision pipeline, sensor registry and hot policy reload.
4. **Enrichment service:** External API adapters, Redis cache, rate limiter, circuit breaker.
5. **Policy/Decision engine:** Thresholds, zone rules, whitelist, TTL — all in `policy.yaml`.
6. **Action agent:** Blocking and unblocking via `ipset`/`iptables`; second whitelist check.
7. **Data store:** PostgreSQL (events, indicators, decisions, sensors, audit log).
8. **Analyst panel:** REST + WebSocket interface.

```mermaid
flowchart LR
    subgraph DMZ
        S1[SSH Honeypot 1]
        S2[SSH Honeypot 2]
        S3[HTTP Honeypot]
    end
    subgraph "Internal network"
        S4[Internal SSH Honeypot]
    end
    S1 --> MQ[(RabbitMQ)]
    S2 --> MQ
    S3 --> MQ
    S4 --> MQ
    MQ --> EN["Analysis Engine (×2)<br/>normalize → enrich → score → decide"]
    EN <--> C[(Redis)]
    EN <--> API[External Intelligence APIs]
    EN <--> REG[(Sensor Registry)]
    EN -->|High score| A[Action Agent]
    EN -->|Medium score| UI[Analyst Panel]
    EN -->|Internal detection| UI
    UI -->|Approval| A
    A --> FW[Perimeter Firewall<br/>ipset + TTL]
    EN --> DB[(PostgreSQL)]
    A --> DB
    DB --> UI
```

### 2. Design Patterns

| Pattern | Where it is used | Rationale |
|---|---|---|
| Publish-Subscribe | Sensors ↔ analysis engine | Loose coupling, sensor independence |
| Pipes and Filters | Analysis pipeline | Steps can be tested and replaced independently |
| Adapter | Intelligence sources, firewall, sensor parsers | Hides diversity behind a single interface |
| Factory | Building adapters from configuration | A new source doesn't affect the rest of the code |
| Strategy | Scoring algorithm | The scoring model can be swapped |
| Cache-Aside | Enrichment | Protects API quota |
| Circuit Breaker | External API calls | The pipeline doesn't clog when an external service fails |
| Command | Block actions | Logging and reversibility |
| Observer | Panel updates | Instant reflection |
| Tolerant Reader | Event processing | The system doesn't stop on an unknown event type |

### 3. Architecture Decision Records

Each ADR is written with the headings Context, Considered Alternatives, Decision and Consequences. The full list and owners are in Section 35 of the specification.

| No | Decision | Considered alternatives |
|---|---|---|
| ADR-001 | Distributed sensors + central analysis topology | P2P network, local analysis on every node |
| ADR-002 | Event-driven asynchronous communication | Synchronous REST |
| ADR-003 | RabbitMQ as message broker | Kafka, MQTT |
| ADR-004 | Tiered decision policy | Fully automatic, fully manual |
| ADR-005 | Time-limited and increasing (TTL) blocking | Permanent blocking |
| ADR-006 | Tiered enrichment, cache, circuit breaker | Direct lookup on every event |
| ADR-007 | STIX 2.1-compatible indicator export | Fully custom format, full STIX everywhere |
| ADR-008 | Modular monolith analysis engine | One microservice per step |
| ADR-009 | Sensor registry and quarantine | Automatic trust, static manual registration |
| ADR-010 | Action by zone (internal → alert) | Single policy |
| ADR-011 | Policy hot-reloaded, code rolled out | Dynamic plugin loading, restart on every change |
| ADR-012 | Stateless engine, two instances | Single instance, in-memory state |
| ADR-013 | Normalization in the sensor agent | Central normalization |
| ADR-014 | Audit log: append-only + hash chain | Ordinary table |
| ADR-015 | Panel frontend technology | React, HTMX |
| ADR-016 | Queue limit + agent buffer | Unbounded queue, drop oldest |
| ADR-017 | Source-based confidence factor | Equal weight for all sensors |

### 4. Accepted Core Trade-offs

- **Speed vs. correctness:** Fully automatic blocking is fastest but carries false-positive risk. With the tiered policy, speed is given up in medium-score cases in favor of correctness.
- **Central analysis vs. resilience:** The center is a single point of failure; in return, cross-sensor correlation and consistent scoring are gained. The risk is reduced with a durable queue and two engine instances.
- **RabbitMQ vs. Kafka:** Kafka offers higher throughput and event replay; its operational complexity is unnecessary at prototype scale.
- **Freshness vs. quota:** Cached reputation data may be a few hours old; in return, quota is preserved. VirusTotal is queried only in the ambiguous band, which means giving up a second opinion for some IPs.
- **Security vs. onboarding speed:** Quarantine delays a new sensor's usefulness until administrator approval; in return, a fake sensor is prevented from getting legitimate IPs blocked.
- **Automation vs. zone:** No automatic blocking in the internal network; since the perimeter firewall has no effect on an attacker already inside, the right action is an alert.
- **Modular monolith vs. microservices:** Independent scaling is lost; simplicity for a small team is gained.

### 5. UML and View Model

Diagrams are prepared within the 4+1 View Model, together with C4 context and container diagrams.

| View | Diagram |
|---|---|
| Scenario | Use case diagram and 11 use case descriptions |
| Logical | Class diagram, indicator and sensor state diagrams |
| Process | Sequence diagrams (automatic block, analyst approval), activity diagram |
| Development | Component diagram, repository structure |
| Physical | Deployment diagram (four networks, containers) |
| Context | C4 levels 1 and 2 |

### 6. Prototype Scope and Demo Scenario

The prototype runs on a single machine with Docker Compose: 4 sensors (2 DMZ SSH, 1 HTTP, 1 internal SSH), RabbitMQ, two analysis engine instances, Redis, PostgreSQL, an `ipset`-based perimeter gateway, the action agent and the panel.

Demo flow (detailed, minute-by-minute version in specification Section 31):

1. Brute-force attack; the score rises, first the approval queue, then an automatic block; detection→block time is shown.
2. Decision rationale: score breakdown, policy version, event timeline.
3. Analyst approves a pending decision.
4. A whitelisted IP is recorded but not blocked.
5. External intelligence service fails; the circuit breaker opens, the pipeline continues.
6. A new sensor is added while the attack continues (quarantine → approval) and the engine is rolled out; zero event loss.
7. Contact with the internal honeypot; alert instead of block.
8. The block is lifted automatically when the TTL expires.

### 7. Schedule (12 Weeks)

| Week | Phase | Outputs |
|---|---|---|
| 1–2 | Analysis and requirements | Scope, numbered requirements, quality scenarios, use cases, repository skeleton and shared schemas |
| 3–4 | Architecture design | C4, component and deployment diagrams, ADR-001…004, 009…013 |
| 5 | Detailed design | Class, sequence, state diagrams, remaining ADRs, freezing the scoring model |
| 6–7 | Infrastructure and sensors | Docker networks, gateway, honeypots, agents, sensor registry, message broker; **first end-to-end flow** |
| 8–9 | Analysis pipeline | Normalization, enrichment, scoring, decision, data layer |
| 10 | Action, panel, optionals | Firewall adapter, panel, observability; if time permits, secondary sensor and replay mode |
| 11 | Testing and evaluation | Quality scenario measurements, security tests, ATAM analysis |
| 12 | Reporting and presentation | Final report, demo rehearsals, presentation |

**Scope cut decision (weeks 7 and 10):** If delayed, cut in this order: secondary `auth_log` sensor, metrics infrastructure, replay mode, and the second engine instance. The core flow (sensor → score → decision → block → panel) is never cut.

### 8. Risks and Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| A legitimate IP is blocked by mistake | Service outage | Static and dynamic whitelist, tiered threshold, TTL, one-click removal, second check in the action agent |
| A compromised or fake sensor injects fake events | Wrong block | Per-sensor credentials, quarantine, spread component is zero for a single sensor |
| External API quota runs out | Enrichment stops | Cache, tiered queries, rate limiter, fallback to scoring with local data |
| Gateway routing complexity in Docker | Schedule slip | Tried in the first week; fallback plan: `DOCKER-USER` chain on the host |
| The attacker notices the honeypot | No data collected | Realistic banners and naming; reported as a limitation |
| A honeypot is compromised and used as a pivot | Intrusion into the real network | Isolated network segment, no outbound traffic, separate management network |
| Broker/database are single instances | Outage | Reported as a prototype constraint; clustering recommended for production |
| Scope creep | Delay | Strict adherence to the out-of-scope list, `docs/backlog.md` |

### 9. Deliverables

- Scope and requirements document (this document)
- Technical specification and 4+1 / C4 diagrams
- ADR set (17 decisions)
- STRIDE threat model and data protection policy
- Traceability matrix (requirement → component → ADR → test)
- Working prototype and source code
- Quality scenario measurement results and ATAM analysis
- Final report, demo and presentation
