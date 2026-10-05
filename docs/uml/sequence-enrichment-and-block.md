# Sequence diagrams — enrichment and automatic block

Detail for PROJECT_SPEC Section 24.2 (Process view, Section 7.3). Section 24.2 shows the happy
path end to end; these diagrams zoom into the two places where most of the failure handling
lives: enrichment (ADR-006) and blocking (ADR-005, Section 14). Mermaid source; GitHub renders it.

## 1. Enrichment of one IP (Enricher, Section 13.2)

Covers: tier 0 skip, private IP, cache hit, cache miss, circuit open, rate limited, provider
failure, and the VirusTotal ambiguous band.

```mermaid
sequenceDiagram
    autonumber
    participant EN as Enricher
    participant IH as Internal history<br/>(Redis windows + PostgreSQL)
    participant LA as Local adapters<br/>(GeoIP, Mock)
    participant C as Cache<br/>ti:{provider}:{ip}
    participant CB as Circuit breaker<br/>cb:{provider}
    participant RL as Rate limiter<br/>rl:{provider}
    participant AB as AbuseIPDB
    participant VT as VirusTotal

    EN->>IH: first_seen, events_10m, distinct_sensors_10m, previous_blocks, event types
    IH-->>EN: internal stats
    EN->>LA: lookup(ip)
    Note over LA: Mock answers only private IPs,<br/>GeoIP is a local file
    LA-->>EN: geoip ok / mock ok

    alt ip_class != public
        Note over EN: external adapters -> not_applicable<br/>(never leaves the system, FR-06)
    else only connection / http_probe in window (tier 0)
        Note over EN: external adapters -> skipped (event_types_only)
    else public IP with meaningful behaviour
        EN->>C: GET ti:abuseipdb:{ip}
        alt cache hit
            C-->>EN: ProviderResult (status cached)
        else cache miss
            EN->>CB: allow(abuseipdb)?
            alt circuit OPEN (less than 60 s since opened)
                CB-->>EN: no
                Note over EN: abuseipdb -> circuit_open (no call, no token spent)
            else CLOSED, or HALF_OPEN trial lock acquired
                CB-->>EN: yes
                EN->>RL: take 1 token (Lua, atomic)
                alt bucket empty
                    RL-->>EN: denied
                    Note over EN: abuseipdb -> rate_limited (never waits)
                else token taken
                    RL-->>EN: ok
                    EN->>AB: GET /api/v2/check (timeout 3 s)
                    alt 200 with valid fields
                        AB-->>EN: abuseConfidenceScore, totalReports, ...
                        EN->>C: SETEX 6 h (1 h if no reports)
                        EN->>CB: record_success -> CLOSED
                    else timeout / 5xx / 429 / connection error
                        AB-->>EN: failure
                        EN->>CB: record_failure (5th in a row -> OPEN)
                        Note over EN: abuseipdb -> error / rate_limited
                    end
                end
            end
        end

        alt abuse_confidence in [20, 79] or no AbuseIPDB result
            Note over EN,VT: same cache -> breaker -> token -> call steps,<br/>cache TTL 12 h, bucket 4/min
            EN->>VT: GET /api/v3/ip_addresses/{ip} (timeout 3 s)
            VT-->>EN: last_analysis_stats
        else clearly good (< 20) or clearly bad (>= 80)
            Note over EN: virustotal -> skipped (tiered_policy)
        end
    end

    Note over EN: completeness: not_applicable ignored,<br/>all ok/cached -> full, none -> none, else partial
    EN-->>EN: ctx.enrichment = EnrichmentResult
```

Redis unavailable (Section 21, degraded mode): the whole "public IP" branch is replaced by
`skipped (degraded)` for every external provider, because neither the cache nor the quota can
be enforced; local adapters still run.

## 2. Automatic block (decision → firewall, Sections 13.5 and 14)

Covers: write-then-publish-then-ack, idempotent redelivery, whitelist re-check, retries with
`BLOCK_FAILED`, TTL expiry, and gateway restart reconciliation.

```mermaid
sequenceDiagram
    autonumber
    participant EN as Engine
    participant DB as PostgreSQL
    participant MQ as RabbitMQ
    participant AA as Action agent
    participant WL as Whitelist<br/>(policy static + DB)
    participant GW as Gateway receiver<br/>(ipset)
    participant UI as Panel

    EN->>DB: BEGIN; decision + breakdown + enrichment + audit row; COMMIT
    EN->>MQ: publish decision (decisions exchange)
    EN->>MQ: publish BlockCommand (actions queue)
    EN->>MQ: ack raw event
    MQ-->>UI: live decision (WebSocket)
    MQ->>AA: BlockCommand(command_id, ip, ttl, decision_id, actor)

    AA->>DB: command_id already in actions?
    alt duplicate delivery
        DB-->>AA: yes
        AA->>MQ: ack (idempotent, nothing else)
    else new command
        AA->>WL: is ip whitelisted? (defence in depth)
        alt whitelisted
            AA->>DB: actions(status = skipped_whitelisted) + audit row
            AA->>MQ: alert "whitelisted IP reached the action agent" (engine bug)
        else not whitelisted
            loop up to 4 attempts, waits 1 s, 2 s, 4 s
                AA->>GW: POST /block {ip, ttl_seconds} -> ipset add ... timeout ttl -exist
                GW-->>AA: ok / error
            end
            alt success
                AA->>DB: actions(executed, executed_at, expires_at) + indicator BLOCKED, block_count + 1 + audit row
            else still failing
                AA->>DB: actions(failed) + indicator BLOCK_FAILED + audit row
                AA->>MQ: alert BLOCK_FAILED (high priority)
            end
        end
        AA->>MQ: ack
    end

    Note over GW: kernel removes the entry when the timeout ends
    loop every sweep interval
        AA->>DB: indicators BLOCKED whose last block expires_at <= now -> EXPIRED + audit row
    end

    opt gateway restarted (boot_id changed, ADR-019)
        AA->>GW: GET /health -> new boot_id
        AA->>DB: active blocks (expires_at > now)
        loop each active block
            AA->>GW: POST /block {ip, ttl_seconds = expires_at - now}
        end
        AA->>MQ: alert "gateway restarted, N blocks re-applied"
    end
```
