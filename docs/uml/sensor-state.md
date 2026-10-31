# Sensor state diagram

Detail for PROJECT_SPEC Section 24.4 (sensor state diagram) and Section 12 (sensor lifecycle):
the states of a sensor in the `sensors` table (Section 15), every transition between them, who
makes it and what it causes. Mermaid source; GitHub renders it. The diagram has exactly the
states of Section 12.1 and exactly the transitions of Section 24.4. Cases the spec does not
define are not drawn; they are listed as [open questions](#open-questions) at the end. The
rationale for registration and quarantine is ADR-009; the indicator states are in
[`logical-view.md`](logical-view.md).

Owner: Role 2 (infrastructure and sensors). Update this file in the same PR as any change to
Section 12, Section 24.4 or ADR-009.

## State diagram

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
    REJECTED --> [*]

    note right of QUARANTINED
        events recorded,
        source_confidence = 0,
        decision at most MONITOR
    end note
    note right of REJECTED
        credentials revoked,
        events rejected by the broker
    end note
```

## States and how events are handled

From Section 12.1; the effect on decisions is Section 13.1 step 6 and Section 13.4 step 2.

| State | Meaning | What happens to the sensor's events | Spec |
|---|---|---|---|
| `QUARANTINED` | Seen for the first time, or metadata changed | Recorded, visible on the panel, `source_confidence = 0` → decision at most `MONITOR` (reason `sensor_not_active`) | §12.1, §13.1 step 6, §13.4 step 2 |
| `ACTIVE` | Approved by an administrator | Scored with full weight (`source_confidence` from `policy.yaml > scoring.source_confidence` for the sensor type) | §12.1, §13.1 step 6 |
| `OFFLINE` | No heartbeat for 90 s | Section 12.1 gives only "alert; automatically back to `ACTIVE` when a heartbeat arrives". Section 13.1 step 6 sets `source_confidence = 0` only for `QUARANTINED` and `DISABLED`, so an event that still arrives is scored like an `ACTIVE` sensor's (open question 6) | §12.1, §13.1 step 6 |
| `DISABLED` | Temporarily disabled by an administrator | Recorded, not scored: `source_confidence = 0` → `MONITOR` (reason `sensor_not_active`) | §12.1, §13.1 step 6, §13.4 step 2 |
| `REJECTED` | Rejected by an administrator | Credentials revoked; events rejected at the broker level and never reach the engine | §12.1, §12.2 |

In every state the zone and status used for an event come from the registry (the
`sensor:{id}:status` cache or, in Redis degraded mode, the `sensors` table), never from the event
or the heartbeat (Section 9.1; Section 34, Rule 14; Section 21).

## Transitions

Triggers: **heartbeat** (a `Heartbeat` on `sensor.heartbeat.<sensor_id>`, Section 10.6, handled by
the engine's registry module), **periodic job** (the `OFFLINE` check, every 30 s), **panel action**
(`POST /api/sensors/{id}/approve` · `/reject` · `/disable` · `/enable`, `admin` only, Section 16).

| # | From | To | Trigger | Written by | Side effects | Spec |
|---|---|---|---|---|---|---|
| T1 | — | `QUARANTINED` | Heartbeat with an unknown `sensor_id` | Registry (engine) | Row inserted into `sensors` (`first_seen`, `sensor_type`, `agent_version`, `last_heartbeat_at`; `declared_zone` is only a suggestion); notification published to the panel; status cache written through | §12.3 step 1, §10.6, UC-07 step 3 |
| T2 | `QUARANTINED` | `ACTIVE` | Panel action `approve` | Panel backend | Authoritative `zone`, `approved_by`, `approved_at` written to `sensors`; audit row; status cache written through, so the next event is scored with full weight | §10.6, §12.3, §15, §16, UC-07 steps 4–5 |
| T3 | `QUARANTINED` | `REJECTED` | Panel action `reject` | Panel backend | Audit row; status cache written through; the sensor's RabbitMQ credentials revoked (`tools/sensor_admin.py`, `make sensor-revoke`) | §12.1, §12.2, §16, §30.3, UC-07 4a |
| T4 | `ACTIVE` | `OFFLINE` | `last_heartbeat_at` older than 90 s | Periodic job (`OfflineCheck`, every 30 s) | Alert (sensor `OFFLINE`); audit row; status cache written through. Runs on both engine instances but works on one per run: `pg_try_advisory_lock(<job key>)`, run skipped if another instance holds it. The transition is a conditional update (`UPDATE sensors … WHERE status = 'ACTIVE' … RETURNING`); the alert and the audit row are written only for the rows returned, so a double run produces each transition once | §12.1, §12.3 step 4 and "Periodic jobs", §21, §22.5, FR-17 |
| T5 | `OFFLINE` | `ACTIVE` | Heartbeat with unchanged metadata | Registry (engine) | `last_heartbeat_at` updated; status cache written through | §12.3 step 3, §21 |
| T6 | `ACTIVE` | `QUARANTINED` | Heartbeat whose `sensor_type`, zone or major version of `agent_version` differs from the registry | Registry (engine) | Alert; status cache written through, so the next event gets `source_confidence = 0` | §12.3 step 2, UC-07 3a |
| T7 | `ACTIVE` | `DISABLED` | Panel action `disable` | Panel backend | Audit row; status cache written through | §12.1, §12.3, §16 |
| T8 | `DISABLED` | `ACTIVE` | Panel action `enable` | Panel backend | Audit row; status cache written through | §12.1, §12.3, §16 |
| — | `REJECTED` | end | — | — | Terminal state; nothing in the spec leaves it | §24.4 |

**Write-through cache, every transition** (Section 12.3): whoever changes a sensor's status writes
the `sensors` table first, then overwrites `sensor:{id}:status` (TTL 60 s); if the cache write
fails, it deletes the entry. The change therefore takes effect on the next event; the TTL only
bounds staleness when both the write and the delete fail.

**Audit rows.** Section 16 requires an audit row for every panel write (T2, T3, T7, T8), and
Section 12.3 writes audit rows for the transitions a periodic job makes (T4). For the transitions
the registry makes on a heartbeat (T1, T5, T6) the spec names a notification or an alert but no
audit row (open question 7).

**A heartbeat that changes nothing** (Section 12.3 step 3) only updates `last_heartbeat_at` and is
not a transition.

## Open questions

Cases the spec does not define, or where two sections do not fit together. None is drawn in the
diagram above; each needs a decision before the registry (#46) or the panel implements it.

1. **Metadata change outside `ACTIVE`.** Section 12.3 step 2 applies to any "known sensor whose
   metadata differs", but Section 24.4 draws only `ACTIVE → QUARANTINED`. Does an `OFFLINE` or a
   `DISABLED` sensor whose heartbeat carries a changed type, zone or major agent version move to
   `QUARANTINED`? For `DISABLED` this would undo an administrator's decision without the
   administrator. And for a sensor that is already `QUARANTINED`: are the stored metadata updated
   to the new values, so that the administrator approves what the sensor now claims?
2. **Zone comparison after approval.** Section 10.6 makes `declared_zone` only a suggestion and
   writes the authoritative zone on approval; Section 12.3 step 2 compares the zone on every
   heartbeat. If the administrator approves a sensor with a zone different from the one it
   declares, does every following heartbeat send it back to `QUARANTINED`? Is the comparison
   between `declared_zone` and the approved zone, or with the zone the sensor declared at first
   registration? Does the approve endpoint (Section 16) take a zone at all?
3. **`DISABLED` sensor without heartbeats.** Section 12.3 step 4 marks only `ACTIVE` sensors
   `OFFLINE`, so a silent `DISABLED` sensor stays `DISABLED` and raises no alert. Section 24.4
   agrees (no `DISABLED → OFFLINE`). Is this intended? After `enable` (T8) a sensor that is no
   longer running becomes `ACTIVE` and then `OFFLINE` at the next check, 30 s later at most.
4. **Silent `QUARANTINED` sensor.** Likewise, a quarantined sensor that stops sending heartbeats
   stays `QUARANTINED` forever, with no alert and no clean-up. Is that accepted (the panel shows
   the last heartbeat, Section 16), or should it expire, alert or be removed?
5. **`sensor_id` reused after `REJECTED`.** A rejected sensor's credentials are revoked, so its
   heartbeats are refused by the broker and never reach the registry. If an administrator issues
   credentials again for the same name (`make sensor-add NAME=<same>`), the registry finds a
   known sensor in `REJECTED`, a state Section 24.4 makes terminal; Section 12.3 step 3 would only
   update `last_heartbeat_at`. Should `sensor_admin.py` refuse a rejected `sensor_id`, should the
   row be reset to `QUARANTINED`, or should a new name be required?
6. **Events from an `OFFLINE` sensor.** Section 12.1 does not say how events are treated in
   `OFFLINE`; Section 13.1 step 6 implies full weight (above). Is that intended? And does an event
   (not a heartbeat) bring the sensor back to `ACTIVE`, or only a heartbeat, as Sections 12.1 and
   12.3 say?
7. **Audit rows for registry transitions.** Should T1, T5 and T6 write an audit row? UC-07's
   postcondition says "the operation is in the audit log", but Section 12.3 does not list one for
   heartbeat handling.
8. **Who revokes the credentials on `reject`.** Section 12.1 and UC-07 4a say the credentials are
   revoked when a sensor is rejected; Section 30.3 has `make sensor-revoke`. Does the panel
   backend revoke the RabbitMQ user itself (it would then need broker administration rights,
   against least privilege, Section 11), or is `make sensor-revoke` a manual step after the panel
   action? In the second case a `REJECTED` sensor can still publish until it is run, and its
   events reach the engine in a state for which Section 12.1 defines no event handling other
   than "rejected at the broker level".
9. **Accepted source states of the panel actions.** Section 16 lists `approve`, `reject`,
   `disable` and `enable` without source states, Section 24.4 draws them only from `QUARANTINED`
   (approve, reject), `ACTIVE` (disable) and `DISABLED` (enable). Is `disable` on an `OFFLINE`
   sensor, `reject` on an `ACTIVE` or `DISABLED` sensor, or `approve` on a `DISABLED` sensor
   refused (and with which HTTP status)?
10. **Race between T4 and T5.** With two engine instances, a heartbeat handled on one instance
    and the `OFFLINE` check on the other can interleave. Section 12.3 requires the job's update to
    be conditional on the expected state; should the condition also re-check
    `last_heartbeat_at < now − 90 s`, so that a heartbeat committed just before the update keeps
    the sensor `ACTIVE`?
11. **`OFFLINE` alert closing and recovery.** When a sensor returns to `ACTIVE` (T5), is the open
    `OFFLINE` alert acknowledged or closed automatically, and is a recovery notification raised?
    Section 21 says only "automatically `ACTIVE` when the heartbeat returns".
12. **Channel of the new-sensor notification.** Section 12.3 step 1 publishes "a notification to
    the panel"; the `alerts` exchange (Section 11) carries the alerts of Section 22.5, which do not
    list a new sensor. Is the notification an alert, or a separate message?

## Implementation status

| Part | Status (2026-10-31) |
|---|---|
| Registry: heartbeat handling (T1, T5, T6), `OfflineCheck` (T4) | Not built; `engine/threatnet_engine/registry/` is a placeholder (#46) |
| Panel sensor actions (T2, T3, T7, T8) | Not built (panel not started) |
| Credential issue and revoke (`tools/sensor_admin.py`) | Skeleton only (#47); lab sensors use `LAB_SENSOR_PASSWORD` and `make lab-setup` in the meantime (Section 17.1) |
