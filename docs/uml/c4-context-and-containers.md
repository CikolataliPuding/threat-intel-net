# C4 model — Level 1 (System Context) and Level 2 (Containers)

Detail for PROJECT_SPEC Sections 7.1–7.2 (logical and physical views of the 4+1 model are in
Section 7.3). Mermaid source; GitHub renders it. Notation follows C4: people and external systems
around the system boundary at Level 1; at Level 2 every container shows its technology and
responsibility, and every arrow its purpose and protocol.

Owner: Role 1 (team lead). Update this file in the same PR as any change to Section 7, Section 9
or Section 11 that adds, removes or rewires a container.

## Level 1 — System Context

Who uses the system, what it depends on, and what it acts on.

```mermaid
flowchart TB
    att["<b>Attacker</b><br/>[Person, external]<br/>Automated scanner, botnet,<br/>or an insider on the internal network"]
    an["<b>SOC Analyst</b><br/>[Person]<br/>Watches live decisions, approves<br/>or rejects pending blocks, responds to alerts"]
    adm["<b>Administrator</b><br/>[Person]<br/>Approves sensors, manages the<br/>whitelist, edits policy.yaml"]

    sys["<b>Distributed and Autonomous<br/>Threat Intelligence Network</b><br/>[Software system]<br/>Detects attackers at first contact with honeypots,<br/>scores them with an explainable 0–100 model and<br/>blocks, escalates or monitors them"]

    ti["<b>External Threat Intelligence</b><br/>[External system]<br/>AbuseIPDB, VirusTotal"]
    fw["<b>Perimeter Firewall</b><br/>[External system]<br/>Simulated in the lab by the<br/>gateway container (ADR-019)"]
    net["<b>Organization Network</b><br/>[External system]<br/>Real servers and user machines"]

    att -- "Interacts with decoy SSH/HTTP services" --> sys
    att -. "Targets" .-> net
    an -- "Monitors, approves, investigates<br/>[HTTPS, WebSocket]" --> sys
    adm -- "Manages sensors, whitelist, policy" --> sys
    sys -- "Looks up public IP reputation<br/>[HTTPS, public IPs only]" --> ti
    sys -- "Time-limited block / unblock" --> fw
    fw -- "Protects" --> net

    classDef person fill:#08427b,stroke:#052e56,color:#ffffff
    classDef system fill:#1168bd,stroke:#0b4884,color:#ffffff
    classDef external fill:#999999,stroke:#6b6b6b,color:#ffffff
    classDef threat fill:#b91c1c,stroke:#7f1d1d,color:#ffffff
    class an,adm person
    class att threat
    class sys system
    class ti,fw,net external
```

| Element | Kind | Relationship to the system | Spec |
|---|---|---|---|
| Attacker | Person (external) | Triggers the system indirectly by touching a honeypot; never uses it | §5 actors, §9.1 |
| SOC Analyst | Person | Approval queue, live stream, indicator detail, alerts (`analyst` role) | §16, UC-03/04/05/10/11 |
| Administrator | Person | Sensor approval, whitelist, policy (`admin` role) | §16, UC-06/07/08 |
| External Threat Intelligence | External system | Reputation of **public** IPs only; cached, rate-limited, behind a circuit breaker | §13.2, FR-06/07, ADR-006 |
| Perimeter Firewall | External system | Receives time-limited blocks; in the lab this is the gateway container | §9, §14, ADR-005, ADR-019 |
| Organization Network | External system | What the firewall protects; internal honeypots live inside it | §9.1, ADR-010 |

## Level 2 — Containers

The containers inside the system boundary, grouped by the Docker network they live on
(Section 9). Labels are kept short so the diagram stays readable; technology, responsibility and
state of every container are in the table below. The gateway sits on several networks and is
drawn in the zone it serves. Sensor agents are attached only to `mgmt_net` and read their
honeypot's log from a volume, so no agent bridges a sensor zone and the management plane (#110).

```mermaid
flowchart TB
    att["<b>Attacker</b><br/>[Person]"]
    an["<b>Analyst / Admin</b><br/>[Person]"]
    ti["<b>AbuseIPDB, VirusTotal</b><br/>[External system]"]

    subgraph SYS["Threat Intelligence Network"]
        direction TB
        subgraph EDGE["attacker_net → dmz_net · internal_net"]
            gw["<b>Gateway</b><br/>[iptables + ipset]<br/>route, drop, TTL"]
            hp["<b>SSH / HTTP honeypots</b><br/>[Cowrie, FastAPI]<br/>decoy services"]
            ihp["<b>Internal honeypot</b><br/>[Cowrie]<br/>zone internal"]
        end
        subgraph MGMT["mgmt_net — unreachable from attackers"]
            sa["<b>Sensor agents</b><br/>[Python]<br/>normalize, mask, buffer"]
            mq["<b>Broker</b><br/>[RabbitMQ]<br/>durable queues"]
            en["<b>Engine ×2</b><br/>[Python]<br/>enrich, score, decide"]
            aa["<b>Action agent</b><br/>[Python]<br/>execute blocks"]
            pn["<b>Panel</b><br/>[FastAPI + UI]<br/>REST, WebSocket"]
            rd[("<b>Cache</b><br/>[Redis]")]
            pg[("<b>Database</b><br/>[PostgreSQL]")]
        end
    end

    att -- "probes, logins" --> gw
    gw -- "allowed traffic" --> hp
    att -. "insider contact" .-> ihp
    hp -- "log volume" --> sa
    ihp -- "log volume" --> sa
    sa -- "RawEvent, heartbeat · AMQPS" --> mq
    mq -- "raw-events · AMQPS" --> en
    en -- "cache, windows" --> rd
    en -- "events, decisions, audit · SQL" --> pg
    en -- "public IPs · HTTPS" --> ti
    en -- "decisions, BlockCommand · AMQPS" --> mq
    mq -- "actions · AMQPS" --> aa
    aa -- "block / unblock · HTTP (ADR-020)" --> gw
    aa -- "actions, audit · SQL" --> pg
    mq -- "decisions, alerts · AMQPS" --> pn
    pn -- "approvals, whitelist · SQL" --> pg
    pn -- "analyst commands · AMQPS" --> mq
    an -- "HTTPS, WebSocket" --> pn

    classDef person fill:#08427b,stroke:#052e56,color:#ffffff
    classDef container fill:#438dd5,stroke:#2e6295,color:#ffffff
    classDef store fill:#2f6fa8,stroke:#1f4b73,color:#ffffff
    classDef honeypot fill:#b45309,stroke:#78350f,color:#ffffff
    classDef perimeter fill:#b91c1c,stroke:#7f1d1d,color:#ffffff
    classDef external fill:#999999,stroke:#6b6b6b,color:#ffffff
    class an person
    class att,gw perimeter
    class ti external
    class hp,ihp,sa honeypot
    class mq,en,aa,pn container
    class rd,pg store
```

| Container | Technology | Responsibility | State | Decisions |
|---|---|---|---|---|
| SSH honeypot | Cowrie | Fake SSH/Telnet with believable hostname and banner; JSON log | Own log | §9.2 |
| HTTP honeypot | FastAPI | Fake admin panel and known vulnerable paths | None | §6 |
| Internal honeypot + agent | Cowrie + Python | Same as the DMZ pair, registered with zone `internal` | Own log, buffer | ADR-010 |
| Sensor agent | Python | Parse and normalize at the edge, mask passwords, buffer on broker outage, heartbeat every 30 s | Local buffer | ADR-013, ADR-016, ADR-009 |
| Message broker | RabbitMQ 3 | Durable delivery of events, decisions, actions, heartbeats, alerts, reloads | Queues | ADR-002, ADR-003 |
| Analysis engine ×2 | Python (modular monolith) | Pipeline (Section 13), sensor registry, policy hot reload | **None** (all in Redis/PostgreSQL) | ADR-001, ADR-004, ADR-008, ADR-010, ADR-011, ADR-012 |
| Cache | Redis 7 | Reputation cache, token buckets, sliding windows, circuit breaker state, sensor status cache | Transient | ADR-006 |
| Database | PostgreSQL 16 | Durable records; append-only, hash-chained audit log | Durable | ADR-014 |
| Action agent | Python | Command execution, whitelist re-check, retries, expiry sweep, reconciliation after a gateway restart | None | ADR-005, ADR-020 |
| Gateway | Linux, iptables + ipset | Routing `attacker_net` → `dmz_net`, enforcement with kernel-side TTL | ipset (lost on restart) | ADR-019, ADR-005 |
| Panel | FastAPI + HTMX (server-rendered, Jinja2) | REST API, WebSocket live feed, analyst/admin UI | None | ADR-015 |
| Metrics collector | Prometheus + Grafana | Scrapes `/metrics` of engine, action agent and panel; quality-scenario dashboard (mandatory, #12) | Yes | Section 22 |

Not drawn, to keep the diagram readable: the Prometheus and Grafana containers (Section 22), the
`*.dlq` dead-letter queues (Section 11), and the gateway's network interface on `mgmt_net`.
