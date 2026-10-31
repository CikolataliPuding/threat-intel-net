# Component and deployment diagrams

Detail for PROJECT_SPEC Section 7.3: the development view (how the code is organized, Section 8)
and the physical view (where it runs, Section 9) of the 4+1 model. Mermaid source; GitHub renders
it. The containers themselves and the messages between them are in
[`c4-context-and-containers.md`](c4-context-and-containers.md) and are not repeated here.

Owner: Role 2 (infrastructure and sensors). Update this file in the same PR as any change to
Section 8, Section 9 or a docker-compose network, capability or volume.

## Deployment diagram — physical view

One Docker host runs the whole system with Docker Compose (Section 6). The lab host is the one
ADR-019 was tested on: Windows 11, Docker Desktop on WSL2. The four networks of Sections 9 and 9.1
are drawn as boxes. Containers attached to one network sit inside its box; the gateway, the only
container attached to several networks, sits outside and has one line to each network it joins.
All sensor agents, DMZ and internal, are on `mgmt_net` only: they read their honeypot's log from a
volume and need no attachment to a sensor zone (§9.1). Solid lines are network attachments, dashed arrows are routes and the
command channel. Capabilities, volumes and decisions per container are in the table below.

```mermaid
flowchart TB
    an["<b>Analyst / Admin</b>"]
    ti["<b>AbuseIPDB, VirusTotal</b><br/>[internet, HTTPS]"]

    subgraph HOST["Docker host · Docker Compose · lab: Windows 11, Docker Desktop on WSL2"]
        direction TB

        subgraph ATT["attacker_net — simulated internet"]
            att["<b>attacker containers</b><br/>NET_ADMIN"]
        end

        gw["<b>gateway</b><br/>NET_ADMIN · ip_forward=1<br/>FORWARD policy DROP<br/>command receiver on mgmt_net"]

        subgraph DMZ["dmz_net — sensor zone"]
            ssh["<b>SSH honeypots ×2</b><br/>[Cowrie] SSH :22"]
            http["<b>HTTP honeypot</b><br/>[FastAPI]"]
            rh["<b>route helper</b><br/>one-shot · NET_ADMIN"]
        end

        subgraph INT["internal_net — organization network"]
            ihp["<b>ssh-int-01</b><br/>[Cowrie]"]
            ins["<b>insider attacker</b>"]
            usr["<b>simulated user machine</b>"]
        end

        subgraph MGMT["mgmt_net — management plane · 172.20.0.0/16"]
            mq["<b>rabbitmq</b><br/>AMQPS"]
            ea["<b>engine-a</b>"]
            eb["<b>engine-b</b>"]
            aa["<b>action-agent</b>"]
            pn["<b>panel</b><br/>exposed"]
            rd[("<b>redis</b>")]
            pg[("<b>postgres</b>")]
            sa["<b>sensor agents</b><br/>one per DMZ honeypot"]
            isa["<b>sensor agent</b><br/>for ssh-int-01"]
            prom["<b>prometheus</b><br/>optional"]
        end
    end

    gw --- ATT
    gw --- DMZ
    gw --- MGMT

    att -. "route to dmz_net via gateway" .-> gw
    rh -. "return route via gateway<br/>(in honeypot netns)" .-> gw
    aa -. "POST /block, /unblock<br/>GET /health (ADR-020)" .-> gw
    ins -. "contact" .-> ihp
    ssh -. "log volume" .-> sa
    http -. "log volume" .-> sa
    ihp -. "log volume" .-> isa
    ea -- "HTTPS, public IPs" --> ti
    eb -- "HTTPS, public IPs" --> ti
    an -- "HTTPS, WebSocket" --> pn

    classDef person fill:#08427b,stroke:#052e56,color:#ffffff
    classDef container fill:#438dd5,stroke:#2e6295,color:#ffffff
    classDef store fill:#2f6fa8,stroke:#1f4b73,color:#ffffff
    classDef honeypot fill:#b45309,stroke:#78350f,color:#ffffff
    classDef perimeter fill:#b91c1c,stroke:#7f1d1d,color:#ffffff
    classDef external fill:#999999,stroke:#6b6b6b,color:#ffffff
    classDef optional fill:#ffffff,stroke:#438dd5,color:#2e6295,stroke-dasharray: 4 3
    class an person
    class att,ins,gw perimeter
    class ti,usr external
    class ssh,http,ihp,rh,sa,isa honeypot
    class mq,ea,eb,aa,pn container
    class rd,pg store
    class prom optional
```

| Container | Networks | Special privileges | Persistent data | Decisions |
|---|---|---|---|---|
| attacker containers | `attacker_net` | NET_ADMIN, for the route to `dmz_net` via the gateway | — | §9, ADR-019 |
| gateway | `attacker_net`, `dmz_net`, `mgmt_net` | NET_ADMIN; `ip_forward=1`; `FORWARD` policy DROP, `threatnet_block` rule first; no NAT; command receiver bound to its `mgmt_net` address, foreground process; healthcheck on `/health` (`rules_loaded`) | `ipset` set in the kernel, **lost on restart** (re-applied by the action agent on a new `boot_id`) | ADR-019, ADR-020, ADR-005, §21 |
| SSH honeypots ×2 (Cowrie) | `dmz_net` | None (T-09); outbound traffic must be blocked (§9.2): a requirement until #41 makes the default route via the gateway mandatory (see note) | Own log `cowrie.json` on a log volume, read by its agent; **contains plaintext passwords** (#43, §20.2), so only this honeypot and its own agent may mount the volume | §6, §9.2, §20.2, ADR-019 |
| HTTP honeypot (FastAPI) | `dmz_net` | None (T-09); outbound traffic must be blocked (§9.2): a requirement until #41 makes the default route via the gateway mandatory (see note) | Own access log `HTTP_HONEYPOT_LOG_PATH` (`/var/log/http-honeypot/access.json`, §17.1) on a log volume, read by its agent; **contains plaintext passwords** (#43, §20.2), so only this honeypot and its own agent may mount the volume | §6, §17.1, §20.2 |
| route helper | Network namespace of one honeypot | NET_ADMIN, one-shot; adds the return route to `attacker_net` via the gateway and, once #41 lands, the mandatory default route via the gateway; must run again after every honeypot restart | — | ADR-019 |
| sensor agent (DMZ, one per honeypot) | `mgmt_net` only; no `dmz_net` attachment, the honeypot log comes from a volume (§9.1) | None; own RabbitMQ user = `sensor_id`, write-only (§12.2) | Local buffer `SENSOR_BUFFER_PATH` (`/var/lib/agent/buffer.jsonl`, max `SENSOR_BUFFER_MAX_MB`); reads `SENSOR_LOG_PATH` from its honeypot's log volume | ADR-013, ADR-016, ADR-009, §9.1 |
| ssh-int-01 (Cowrie) | `internal_net` | None | Own log `cowrie.json` on a log volume, read by its agent; **contains plaintext passwords** (#43, §20.2), so only this honeypot and its own agent may mount the volume | §9.1, §20.2, ADR-010 |
| sensor agent for ssh-int-01 | `mgmt_net` only (confirmed by the team lead, #110) | Same as the DMZ agents | Local buffer; reads the ssh-int-01 log from its log volume | §9.1, ADR-010 |
| insider attacker | `internal_net` | — | — | §9.1 |
| simulated user machine | `internal_net` | — | — | §9.1 |
| rabbitmq | `mgmt_net` | — | Durable queues | ADR-002, ADR-003, ADR-016 |
| engine-a, engine-b | `mgmt_net`; outbound HTTPS to the intelligence APIs | None; separate services for the rolling update, healthcheck `/health` | None (stateless); reads `POLICY_FILE`, `MOCK_REPUTATION_FILE` (`/etc/threatnet/`), `GEOIP_DB_PATH` | ADR-008, ADR-011, ADR-012, §18.3 |
| redis | `mgmt_net` | — | Transient (cache, windows, buckets) | ADR-006 |
| postgres | `mgmt_net` | — | Durable volume; append-only, hash-chained `audit_log` | ADR-014, §15 |
| action-agent | `mgmt_net` | None (no NET_ADMIN, no docker.sock) | None | ADR-020, ADR-005, §14 |
| panel | `mgmt_net`; exposed to analysts | — | None | ADR-015, §16 |
| prometheus (optional) | `mgmt_net` | — | Metric store; config `ops/prometheus.yml` | §22 |

Not drawn: the subnets of `attacker_net`, `dmz_net` and `internal_net` and every container address
(the spec fixes only `mgmt_net` = `172.20.0.0/16` in `whitelist_static`; the `172.21.0.1/32`
gateway entry does not yet match a lab address and moves to #41, ADR-019); port numbers other than
SSH 22 (the panel and the HTTP honeypot are only "exposed"); the internal ports `5671` (AMQPS) and
`9100` (`/metrics`); the `*.dlq` queues; the honeypot default route via the gateway (see the egress
note); and any line from a sensor agent to `dmz_net` or `internal_net`, since no agent is attached
to a sensor zone.

**Host ports:** `5672`, `15672` (RabbitMQ) and `6379` (Redis) are published on host loopback
(127.0.0.1), lab only (#109), for the host lab scripts. They are not reachable from outside the
host and are not part of the container topology above.

**Honeypot egress (T-09, §9.2):** Accepted (#110 review): the default route via the gateway becomes
mandatory in #41; until #41 lands this is a requirement, not yet an enforced property. The gateway's
`FORWARD` policy DROP only covers traffic routed through the gateway, so egress is blocked once each
honeypot's default route points at the gateway.

## Component diagram — development view

The deployable units of Section 8 and their code dependencies. `shared/threatnet_shared` is the
contract every Python service builds on: the message schemas, the broker helpers and the JSON
logger. Inside the engine the arrows with numbers are the pipeline order of Section 13; the
other arrows are "uses". The sensor agent publishes events and heartbeats through `shared` mq and
falls back to its buffer when the broker is down. Runtime traffic between units goes through the broker and the database
and is shown in the C4 container diagram, not here.

```mermaid
flowchart TB
    subgraph SH["shared/threatnet_shared — contract"]
        direction LR
        sch["schemas · enums"]
        mqh["mq<br/>publish, consume, confirms"]
        log["logging<br/>JSON, correlation IDs"]
        js["json_schema/"]
    end

    subgraph SA["sensors/sensor-agent"]
        direction TB
        par["parsers<br/>cowrie · http · authlog"]
        msk["masking"]
        buf["buffer"]
        hb["heartbeat"]
    end

    subgraph EN["engine/threatnet_engine"]
        direction TB
        main["main<br/>consumers, SIGTERM"]
        pipe["pipeline"]
        cfg["config<br/>policy.yaml, hot reload"]
        reg["registry"]
        nrm["normalize"]
        subgraph ENR["enrich"]
            direction LR
            ad["adapters"]
            ca["cache"]
            rl["rate_limiter"]
            cb["circuit_breaker"]
        end
        sc["score/strategies"]
        dp["decide/policy"]
        per["persistence"]
        met["metrics"]
    end

    subgraph AA["action-agent"]
        fwa["BlockCommand ·<br/>FirewallAdapter (ipset, dryrun)"]
    end

    subgraph GW["gateway"]
        rcv["rules · command receiver"]
    end

    subgraph PN["panel"]
        direction TB
        fe["frontend<br/>HTMX + Jinja2"]
        be["backend<br/>REST, WebSocket"]
    end

    tools["tools<br/>sensor_admin · policy_reload<br/>verify_audit_chain · gen_json_schema<br/>lab_setup · watch_decisions<br/>wait_healthy"]

    par --> msk
    msk -. "broker down" .-> buf

    main --> pipe
    pipe -- "1" --> nrm
    nrm -- "2" --> ENR
    ENR -- "3" --> sc
    sc -- "4" --> dp
    dp -- "5 persist" --> per
    per -- "6 publish" --> mqh
    nrm --> reg
    cfg --> nrm
    cfg --> sc
    cfg --> dp

    fwa -. "HTTP (ADR-020)" .-> rcv
    fe --> be

    SA --> SH
    EN --> SH
    AA --> SH
    be --> SH
    tools --> SH
    js -. "generated from" .-> sch

    classDef contract fill:#1168bd,stroke:#0b4884,color:#ffffff
    classDef module fill:#438dd5,stroke:#2e6295,color:#ffffff
    classDef edge fill:#b45309,stroke:#78350f,color:#ffffff
    classDef perimeter fill:#b91c1c,stroke:#7f1d1d,color:#ffffff
    class sch,mqh,log,js contract
    class main,pipe,cfg,reg,nrm,ad,ca,rl,cb,sc,dp,per,met,fwa,fe,be,tools module
    class par,msk,buf,hb edge
    class rcv perimeter
```

| Unit | Responsibility | Depends on | Owner (§33) |
|---|---|---|---|
| `shared/threatnet_shared` | Data contracts (`schemas.py`, `enums.py`), broker helpers with publisher confirms (`mq.py`), JSON logger (`logging.py`), generated JSON Schema for contract tests | Pydantic v2, aio-pika | Role 1 |
| `sensors/sensor-agent` | Tail the honeypot log, parse and normalize at the edge, mask passwords, publish `RawEvent`, buffer during broker outages, heartbeat every 30 s | `shared` (schemas, mq, logging) | Role 2 (core: publisher, buffer, heartbeat) |
| · `parsers/` | `cowrie_parser.py`, `http_parser.py`, `authlog_parser.py` → `RawEvent` | `shared` schemas | Role 5 |
| · `masking.py` | `password_masked`, `password_hmac`, `password_length`; agent refuses to start without `PASSWORD_HMAC_KEY` | — | Role 3 |
| · `buffer.py`, `heartbeat.py` | Local disk buffer (ADR-016); heartbeat (§10.6, §12.3) | `shared` mq | Role 2 |
| `engine/threatnet_engine` | Pipeline `Normalizer → Enricher → Scorer → DecisionMaker → Persister → Publisher` (§13), sensor registry, policy hot reload; runs as engine-a and engine-b | `shared`, Redis, PostgreSQL, intelligence APIs | Role 1 (skeleton, scoring, decision, config) |
| · `main.py`, `pipeline.py` | Consumer setup, graceful shutdown (§18.4), filter chain | all engine modules | Role 1 |
| · `config/` | Load and validate `policy.yaml` (`PolicyConfig`), hot reload, `config_versions` | `shared` schemas | Role 1 |
| · `registry/` | Sensor registry, heartbeat handling, quarantine, offline check | `persistence`, Redis | Role 2 |
| · `normalize/` | Validation, IP class, UTC, idempotency, whitelist, zone and status from the registry, sliding windows | `registry`, `config` | Role 1 |
| · `enrich/` | `adapters/` (abuseipdb, virustotal, geoip, mock) behind `ThreatIntelAdapter`, `cache.py`, `rate_limiter.py`, `circuit_breaker.py` | Redis, httpx | Role 3 |
| · `score/strategies/` | `ScoringStrategy`, `weighted.py` (`weighted_v1`) | `config` | Role 1 |
| · `decide/policy.py` | Ordered decision rules, TTL | `config` | Role 1 |
| · `persistence/` | SQLAlchemy models, repositories, Alembic migrations, audit chain | PostgreSQL | Role 3 |
| · `metrics.py` | Prometheus metrics (§22.4) | prometheus client | Role 4 |
| `action-agent` | Consume `actions`, execute `BlockCommand` through `FirewallAdapter`, whitelist re-check, retries, expiry sweep, re-apply after a gateway restart | `shared`, PostgreSQL, gateway receiver (ADR-020) | Role 3 |
| `gateway` | `iptables` + `ipset` rules, routing, HTTP command receiver | Linux `iptables`, `ipset` | Role 2 |
| `panel/backend` | REST API, WebSocket live feed, auth and roles, analyst commands as `BlockCommand` | `shared`, PostgreSQL, Redis | Role 4 |
| `panel/frontend` | Analyst and admin screens (§16) | `panel/backend` | Role 4 |
| `tools/` | `sensor_admin.py`, `policy_reload.py`, `verify_audit_chain.py`, `gen_json_schema.py`, `lab_setup.py`, `watch_decisions.py`, `wait_healthy.sh` | `shared` (schemas, mq); `lab_setup.py` uses the broker management API and Redis over host loopback (#109) | Role 2 (sensor_admin, wait_healthy), Role 1 (policy_reload, gen_json_schema, lab_setup, watch_decisions), Role 3 (verify_audit_chain) |

Not drawn: `attack-sim/`, `ops/` and `tests/` (not deployed with the system); the `logging`
dependency of each module (every module uses it, Rule 17); the inner structure of the action
agent, gateway and panel, which Section 8 does not list. The gateway has no arrow to `shared`:
its contract with the action agent is the ADR-020 HTTP protocol, and the spec does not say the
receiver uses the shared package.
