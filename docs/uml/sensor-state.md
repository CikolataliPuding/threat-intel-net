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
| `OFFLINE` | No heartbeat for 90 s | Section 12.1 gives only "alert; automatically back to `ACTIVE` when a heartbeat arrives". Section 13.1 step 6 sets `source_confidence = 0` only for `QUARANTINED` and `DISABLED`, so an event that still arrives is scored like an `ACTIVE` sensor's (lead question 4) | §12.1, §13.1 step 6 |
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
| T4 | `ACTIVE` | `OFFLINE` | `last_heartbeat_at` older than 90 s | Periodic job (`OfflineCheck`, every 30 s) | Alert (sensor `OFFLINE`); audit row; status cache written through. Runs on both engine instances but works on one per run: `pg_try_advisory_lock(<job key>)`, run skipped if another instance holds it. The transition is a conditional update (`UPDATE sensors … WHERE status = 'ACTIVE' … RETURNING`); the alert and the audit row are written only for the rows returned, so a double run produces each transition once. Proposed by Role 2 (P3, not yet confirmed): the update also re-checks the heartbeat age, `UPDATE sensors SET status = 'OFFLINE' WHERE status = 'ACTIVE' AND last_heartbeat_at < now() - interval '90 seconds' RETURNING ...` | §12.1, §12.3 step 4 and "Periodic jobs", §21, §22.5, FR-17 |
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
audit row (lead question 5).

**A heartbeat that changes nothing** (Section 12.3 step 3) only updates `last_heartbeat_at` and is
not a transition.

## Open questions

Cases the spec does not define, or where two sections do not fit together. None is drawn in the
diagram above. The registry (#46) belongs to Role 2, so the questions about its own behaviour are
answered below as Role 2 proposals; the rest need a decision by the team lead. A proposal that is
confirmed in review is drawn in a separate PR; until then the diagram shows only what the spec
defines.

### Proposed by Role 2 (to be confirmed in review)

**P1 (was Q3). A silent `DISABLED` sensor does not become `OFFLINE`.** The `OFFLINE` check keeps
selecting only `ACTIVE` sensors (Section 12.3 step 4). Rationale: a `DISABLED` sensor's events
are not scored anyway (Section 12.1), so an `OFFLINE` alert for it would only be noise for the
analyst; the panel's Sensors screen already shows `last_heartbeat_at` (Section 16), so an
administrator who re-enables a sensor can see whether it is running. After `enable` (T8) a sensor
that is not running becomes `ACTIVE` and then `OFFLINE` at the next check, 30 s later at most,
which is the normal health path.

**P2 (was Q4). A silent `QUARANTINED` sensor raises no alert and is not cleaned up
automatically.** The panel shows its `last_heartbeat_at` and how long it has been in quarantine;
deleting or rejecting it is the administrator's decision. Rationale: a quarantined sensor has no
effect on scoring (`source_confidence = 0`), so its silence does not reduce protection, and an
automatic clean-up would be a lifecycle decision taken without the administrator, which is what
the quarantine step exists to prevent (ADR-009).

**P3 (was Q10). The `OFFLINE` check re-checks the heartbeat age in its conditional update:**

```sql
UPDATE sensors
   SET status = 'OFFLINE'
 WHERE status = 'ACTIVE'
   AND last_heartbeat_at < now() - interval '90 seconds'
RETURNING ...;
```

Rationale: one condition covers both races. A heartbeat committed on the other engine instance
between the job's read and its update moves `last_heartbeat_at` forward, so the row no longer
matches and the sensor stays `ACTIVE`; an accidental second run of the job by the other engine
instance finds the row already `OFFLINE` and returns nothing, so the alert and the audit row are
written once. The advisory lock (Section 12.3) stays as the first guard. Recorded in row T4.

**P4 (was Q11). On `OFFLINE → ACTIVE` (T5) the open `OFFLINE` alert of that sensor is closed and
a recovery notification is raised.** Rationale: Section 21 already returns the sensor to `ACTIVE`
automatically; leaving its `OFFLINE` alert open would show the analyst a problem that no longer
exists, and the recovery notification records on the panel when the sensor came back. The
channel of the notification follows the answer to lead question 8.

### Questions for the team lead

1. **Metadata change outside `ACTIVE`.** Section 12.3 step 2 applies to any "known sensor whose
   metadata differs", but Section 24.4 draws only `ACTIVE → QUARANTINED`. Does an `OFFLINE` or a
   `DISABLED` sensor whose heartbeat carries a changed type, zone or major agent version move to
   `QUARANTINED`? For `DISABLED` this would undo an administrator's decision without the
   administrator. And for a sensor that is already `QUARANTINED`: are the stored metadata updated
   to the new values, so that the administrator approves what the sensor now claims?
   *Why the lead:* it adds transitions to Section 24.4 and decides how far quarantine overrides an
   administrator's decision, the security trade-off of ADR-009.
2. **Zone comparison after approval.** Section 10.6 makes `declared_zone` only a suggestion and
   writes the authoritative zone on approval; Section 12.3 step 2 compares the zone on every
   heartbeat. If the administrator approves a sensor with a zone different from the one it
   declares, does every following heartbeat send it back to `QUARANTINED`? Is the comparison
   between `declared_zone` and the approved zone, or with the zone the sensor declared at first
   registration? Does the approve endpoint (Section 16) take a zone at all?
   *Why the lead:* zone approval decides between blocking and `ALERT` (ADR-010), and the answer
   resolves a conflict between Sections 10.6 and 12.3.
3. **`sensor_id` reused after `REJECTED`.** A rejected sensor's credentials are revoked, so its
   heartbeats are refused by the broker and never reach the registry. If an administrator issues
   credentials again for the same name (`make sensor-add NAME=<same>`), the registry finds a
   known sensor in `REJECTED`, a state Section 24.4 makes terminal; Section 12.3 step 3 would only
   update `last_heartbeat_at`. Should `sensor_admin.py` refuse a rejected `sensor_id`, should the
   row be reset to `QUARANTINED`, or should a new name be required?
   *Why the lead:* it reopens a state Section 24.4 makes terminal and touches sensor identity
   (T-01, T-12).
4. **Events from an `OFFLINE` sensor.** Section 12.1 does not say how events are treated in
   `OFFLINE`; Section 13.1 step 6 implies full weight (above). Is that intended? And does an event
   (not a heartbeat) bring the sensor back to `ACTIVE`, or only a heartbeat, as Sections 12.1 and
   12.3 say?
   *Why the lead:* it decides `source_confidence` in the Normalizer (Section 13.1, ADR-017), which
   is engine core, not registry behaviour.
5. **Audit rows for registry transitions.** Should T1, T5 and T6 write an audit row? UC-07's
   postcondition says "the operation is in the audit log", but Section 12.3 does not list one for
   heartbeat handling.
   *Why the lead:* it sets the audit scope (FR-14, ADR-014), which applies to every component.
6. **Who revokes the credentials on `reject`.** Section 12.1 and UC-07 4a say the credentials are
   revoked when a sensor is rejected; Section 30.3 has `make sensor-revoke`. Does the panel
   backend revoke the RabbitMQ user itself (it would then need broker administration rights,
   against least privilege, Section 11), or is `make sensor-revoke` a manual step after the panel
   action? In the second case a `REJECTED` sensor can still publish until it is run, and its
   events reach the engine in a state for which Section 12.1 defines no event handling other
   than "rejected at the broker level".
   *Why the lead:* giving the panel broker administration rights is a least-privilege and threat
   model decision (Section 11, T-06).
7. **Accepted source states of the panel actions.** Section 16 lists `approve`, `reject`,
   `disable` and `enable` without source states, Section 24.4 draws them only from `QUARANTINED`
   (approve, reject), `ACTIVE` (disable) and `DISABLED` (enable). Is `disable` on an `OFFLINE`
   sensor, `reject` on an `ACTIVE` or `DISABLED` sensor, or `approve` on a `DISABLED` sensor
   refused (and with which HTTP status)?
   *Why the lead:* it defines the panel API (Section 16, owned by Role 4) and adds transitions to
   Section 24.4.
8. **Channel of the new-sensor notification.** Section 12.3 step 1 publishes "a notification to
   the panel"; the `alerts` exchange (Section 11) carries the alerts of Section 22.5, which do not
   list a new sensor. Is the notification an alert, or a separate message? The recovery
   notification of P4 follows the same answer.
   *Why the lead:* it changes the alert list of Section 22.5 or the messaging of Section 11, both
   shared by every component.

## Implementation status

| Part | Status (2026-10-31) |
|---|---|
| Registry: heartbeat handling (T1, T5, T6), `OfflineCheck` (T4) | Not built; `engine/threatnet_engine/registry/` is a placeholder (#46) |
| Panel sensor actions (T2, T3, T7, T8) | Not built (panel not started) |
| Credential issue and revoke (`tools/sensor_admin.py`) | Skeleton only (#47); lab sensors use `LAB_SENSOR_PASSWORD` and `make lab-setup` in the meantime (Section 17.1) |
