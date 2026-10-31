# Sequence diagrams — enrichment and automatic block

Detail for PROJECT_SPEC Section 24.2 (Process view, Section 7.3). Section 24.2 shows the happy
path end to end; these diagrams zoom into the two places where most of the failure handling
lives: enrichment (ADR-006) and blocking (ADR-005, Section 14). Mermaid source; GitHub renders it.

## 1. Enrichment of one IP (Enricher, Section 13.2)

Covers: tier 0 skip, private IP, cache hit, cache miss, circuit open (including a half-open
trial taken by the other engine instance), rate limited, provider failure, and the VirusTotal
ambiguous band.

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
            else HALF_OPEN, trial lock held by the other engine instance
                CB-->>EN: no
                Note over EN: abuseipdb -> circuit_open (only one trial call for both instances)
            else CLOSED, or HALF_OPEN trial lock acquired by this instance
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

Covers: the IP's row lock, write-then-publish-then-ack, idempotent redelivery, whitelist
re-check (also on re-apply), the ADR-020 retry rule (`5xx`, `503` and transport errors retried,
`4xx` not), `BLOCK_FAILED`, TTL expiry, and gateway restart reconciliation.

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

    EN->>DB: one transaction holding the IP's row lock: decision + breakdown + enrichment + audit row
    Note over EN,DB: the row lock keeps two engine instances from deciding twice for one IP (Section 13.4, ADR-012)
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
            loop up to 4 attempts while the answer is 5xx, 503 or a transport error (waits 1 s, 2 s, 4 s)
                AA->>GW: POST /block {ip, ttl_seconds} + bearer token -> ipset add ... timeout ttl -exist
                GW-->>AA: 200 / 400 / 401 / 503 / 500
            end
            alt 200
                AA->>DB: actions(executed, executed_at, expires_at) + indicator BLOCKED + audit row
                Note over AA,DB: block_count + 1 only if the IP had no unexpired block (Section 14)
            else 4xx (bad input or token): no retry
                AA->>DB: actions(failed) + indicator BLOCK_FAILED + audit row
                AA->>MQ: alert BLOCK_FAILED (high priority)
            else still 5xx / 503 / transport error after 3 retries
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

    loop every GATEWAY_CHECK_INTERVAL_S
        AA->>GW: GET /health (no token)
        alt 503, rules_loaded false
            GW-->>AA: boot_id, rules_loaded false
            Note over AA: gateway not ready: wait for the next check
        else 200, boot_id unchanged
            GW-->>AA: same boot_id
        else 200, boot_id changed (gateway restarted, set empty, ADR-019 and ADR-020)
            GW-->>AA: new boot_id
            AA->>DB: active blocks (expires_at > now)
            loop each active block
                AA->>WL: is ip whitelisted now? (defence in depth, T-11)
                alt whitelisted since it was blocked
                    AA->>DB: actions(skipped_whitelisted) + audit row (not re-applied)
                else not whitelisted
                    AA->>GW: POST /block {ip, ttl_seconds = expires_at - now} (remaining TTL, ADR-005)
                end
            end
            AA->>MQ: alert "gateway restarted, N blocks re-applied"
        end
    end
```
