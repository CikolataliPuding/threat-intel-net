# Sequence diagram — evaluating a pending decision (UC-03)

Detail for PROJECT_SPEC Section 5 (UC-03, FR-12). The use case lists one main flow and three
alternative flows; this diagram shows who does what in each of them, down to the conditional
updates that keep a double click or a race with the timeout from producing a transition twice.
Mermaid source; GitHub renders it.

Covers: opening the approval queue and one decision, approval producing a `BlockCommand` with
`actor=analyst:n` (main flow), 3a rejection with a mandatory reason, 3b "already blocked" when
the score reached 80 meanwhile, and 3c the approval timeout (periodic job, `MONITORING`, never a
block).

```mermaid
sequenceDiagram
    autonumber
    actor AN as Analyst
    participant PN as Panel<br/>(FastAPI + HTMX)
    participant DB as PostgreSQL
    participant EN as Engine<br/>(periodic job)
    participant MQ as RabbitMQ<br/>(actions queue)
    participant AA as Action agent
    participant GW as Gateway receiver<br/>(ipset)

    Note over AN,PN: precondition: decision is PENDING_APPROVAL, analyst is logged in
    AN->>PN: open the approval queue
    PN->>DB: pending approvals (GET /api/approvals?status=pending)
    DB-->>PN: pending decisions
    PN-->>AN: queue listed by score
    AN->>PN: open one decision
    PN->>DB: breakdown, event timeline, enrichment results
    DB-->>PN: decision details
    PN-->>AN: score breakdown, event timeline, enrichment

    alt analyst approves (main flow)
        AN->>PN: POST /api/approvals/{decision_id}/approve
        PN->>DB: conditional update: approval pending -> approved + audit row
        alt 3b. indicator already BLOCKED (new events pushed the score to 80 or more)
            DB-->>PN: no row updated
            PN-->>AN: "already blocked", no second command
        else still PENDING_APPROVAL
            DB-->>PN: row updated
            PN->>MQ: BlockCommand(decision_id, ip, ttl, actor = analyst:n)
            PN-->>AN: approved
            MQ->>AA: BlockCommand
            AA->>GW: POST /block {ip, ttl_seconds} -> ipset add ... timeout ttl -exist
            GW-->>AA: 200
            AA->>DB: actions(executed) + indicator BLOCKED + audit row
        end
    else 3a. analyst rejects
        AN->>PN: POST /api/approvals/{decision_id}/reject (reason is mandatory)
        alt reason missing
            PN-->>AN: validation error, nothing is written
        else reason given
            PN->>DB: conditional update: approval pending -> rejected, indicator MONITORING + audit row
            PN-->>AN: rejected
        end
    else 3c. no answer for approval_timeout_minutes (4 hours)
        Note over EN,DB: runs on both engine instances, work on one per run (advisory lock, ADR-012)
        EN->>DB: conditional update: PENDING_APPROVAL -> MONITORING, marked "timed out" + audit row
        Note over DB: a timeout never escalates to a block (issue 10)
    end
    Note over AN,PN: postcondition: decision approved / rejected / expired
```

The approve path publishes the same `BlockCommand` as an automatic block (Section 10.5); only
`actor` differs. Execution, retries and the failure cases after the command is queued (`BLOCK_FAILED`, TTL
expiry, gateway restart) are the ones shown in
[`sequence-enrichment-and-block.md`](sequence-enrichment-and-block.md), section 2.

Every state change above is a conditional update (`UPDATE … WHERE state = <expected> …
RETURNING`), so a double click, a second analyst on the same decision, or a race with the timeout
produces each transition once (Section 13.4).
