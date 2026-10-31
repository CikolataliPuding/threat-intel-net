# ADR-009: Sensors self-register and start in quarantine

- **Status:** Accepted (2026-10-22, team lead)
- **Date:** 2026-10-18
- **Decision owner:** Infrastructure and sensors (Role 2)
- **Related requirements:** FR-03, FR-04, FR-17, NFR-04, NFR-09

## Context
Sensors are the only source of events (Section 2), and every event can move an IP towards a
block. How a sensor becomes known to the system, and when its events start to count, is
constrained by:

- **Adding sensors without stopping the system.** Section 12 sets the goal that new sensors are
  added "without restarting any component" (NFR-06). NFR-04 / QS-04 require going from 3 to 10
  sensors without code changes. UC-07 describes the flow: the administrator issues credentials
  (`make sensor-add NAME= TYPE= ZONE=`), the sensor container is started and "no other component
  is restarted". Section 18.1 lists "new sensor of an existing type" as a change with no code and
  no downtime.
- **Fake and compromised sensors.** NFR-09 / QS-09 require that events from an unauthorized or
  quarantined sensor never lead to a block decision. T-01 (a fake sensor injects fake events) and
  T-12 (a sensor impersonates another sensor) target the broker and the registry; T-02 (a
  compromised real sensor gets a legitimate IP blocked) is rated a medium, accepted risk
  (Section 19). Getting legitimate IPs blocked (self-inflicted denial of service) is an attractive
  goal for an attacker (Section 19).
- **Zone is a security property.** The sensor zone decides between score-based blocking and a
  score-independent `ALERT` (Section 9.1, ADR-010). It must come from the registry, not from the
  sensor's own claim (Section 9.1; Section 34, Rule 14); the heartbeat's `declared_zone` is only a
  suggestion at first registration (Section 10.6).
- **Sensor health.** FR-17 requires an "offline" alert for a sensor whose heartbeat stops;
  Section 21 lists "Sensor stopped" as a failure mode detected by the heartbeat (90 s). The
  panel shows state, zone, last heartbeat and buffer fill per sensor (Section 16).

The broker that carries heartbeats and enforces per-sensor identity is chosen in ADR-003; the
two-instance engine that runs the registry is decided in ADR-012. Normalization at the edge and
the sensor types themselves belong to ADR-013. None of these are reopened here.

## Considered Alternatives
1. **Automatic trust** — every sensor that sends a heartbeat becomes `ACTIVE` at once.
   - Pros: zero administrative overhead; a new sensor is useful from its first event.
   - Cons: a sensor with stolen credentials or a wrong configuration (e.g. wrong type or zone)
     scores with full weight immediately and can get legitimate IPs blocked with fake events
     (T-01, T-02); nothing stops a metadata change from taking effect silently; it contradicts
     NFR-09.
2. **Static manual registry** — every sensor is written by hand into a configuration file that
   the engine reads.
   - Pros: full control; no sensor is known to the system unless an administrator listed it.
   - Cons: every new sensor needs a configuration change before it can send anything, so adding
     a sensor becomes a coordinated change of the engine's configuration instead of "credentials +
     container" (UC-07, Section 18.1). If the file is treated as infrastructure configuration,
     Section 17 requires the service to be restarted (rolling) for it to take effect, which works
     against the Section 12 goal and NFR-06; the sensor's health is still not tracked unless a
     heartbeat mechanism is added anyway (FR-17).
3. **Self-registration with quarantine** — sensors announce themselves with heartbeats; a sensor
   seen for the first time, or whose metadata changed, is recorded but has no effect on scoring
   until an administrator approves it.
   - Pros: no restart and no configuration change in the engine to add a sensor; a fake or
     misconfigured sensor cannot influence decisions; the same heartbeat gives health tracking.
   - Cons: a manual approval step before a new sensor is useful (see Consequences).

## Decision
Alternative 3, because it is the only one that adds sensors without touching any running
component (Section 12, UC-07) while keeping unapproved sensors out of every decision (NFR-09).

**Identity at the broker** (Section 12.2, enforced by RabbitMQ as decided in ADR-003):

- Every sensor has its own broker user whose username equals the `sensor_id`, issued by
  `tools/sensor_admin.py` (`make sensor-add` / `make sensor-revoke`).
- The user may only write to the `threatnet.events` exchange, restricted by topic authorization
  to `event.<own sensor_type>.*` and `sensor.heartbeat.<own sensor_id>`; it has no read
  permission.
- The agent sets the AMQP `user_id` property on every message and the broker verifies that it
  equals the connection user. The engine additionally compares `user_id` with the `sensor_id` in
  the body; on a mismatch the event is rejected and a security alert is raised (T-12; Section
  13.1, step 6).

**States** (Section 12.1):

| State | Meaning | Effect on events |
|---|---|---|
| `QUARANTINED` | Seen for the first time, or metadata changed | Recorded, visible on the panel, `source_confidence = 0` → decision at most `MONITOR` |
| `ACTIVE` | Approved by an administrator | Scored with full weight |
| `OFFLINE` | No heartbeat for 90 s | Alert; automatically back to `ACTIVE` when a heartbeat arrives |
| `DISABLED` | Temporarily disabled by an administrator | Recorded, not scored |
| `REJECTED` | Rejected by an administrator | Credentials revoked; events rejected at the broker level |

**Heartbeat handling** (Section 12.3). Every sensor agent sends a heartbeat every 30 s with
routing key `sensor.heartbeat.<sensor_id>` (schema: Section 10.6). The engine's registry module:

1. Unknown `sensor_id` → inserted into the `sensors` table as `QUARANTINED`; a notification is
   published to the panel.
2. Known sensor whose metadata (`sensor_type`, `zone`, major version of `agent_version`) differs
   from the registry → moved to `QUARANTINED`; alert.
3. Otherwise `last_heartbeat_at` is updated; an `OFFLINE` sensor returns to `ACTIVE`.
4. Periodic check every 30 s: `ACTIVE` sensors whose `last_heartbeat_at` is older than 90 s →
   `OFFLINE` + alert.

The authoritative zone is written to the `sensors` table when the administrator approves the
sensor (Section 10.6); approval and rejection go through the panel (`POST
/api/sensors/{id}/approve` · `/reject` · `/disable` · `/enable`, `admin` only, Section 16).

**Effect on decisions.** The Normalizer takes `sensor_zone` and `sensor_status` from the
registry and sets `source_confidence` from `policy.yaml > scoring.source_confidence`, or 0 if
the sensor is `QUARANTINED` or `DISABLED` (Section 13.1, step 6). The score is multiplied by
`source_confidence` (Section 13.3), and the DecisionMaker returns `MONITOR` with reason
`sensor_not_active` when `source_confidence == 0` (Section 13.4, step 2), before any zone or
threshold rule is applied.

**Status cache.** The engine caches sensor status in Redis as `sensor:{id}:status` with a TTL of
60 s, so the database is not queried on every event (Section 12.3). When Redis is unreachable,
sensor status is read directly from the database (Section 21, degraded mode).

## Consequences
- Positive:
  - A fake sensor without credentials is rejected by the broker, an impersonating one by the
    `user_id` check, and a sensor with valid but stolen credentials or a wrong configuration is
    held in quarantine where it can produce at most `MONITOR` (T-01, T-12, NFR-09).
  - A new sensor is added with credentials and a container only; no engine, broker or panel
    restart and no engine configuration change (UC-07, Section 18.1, NFR-04, NFR-06).
  - A changed type, zone or major agent version cannot take effect silently; the sensor goes back
    to quarantine and an alert is raised (Section 12.3, step 2).
  - The heartbeat that registers a sensor also tracks its health: `OFFLINE` and the alert after
    90 s of silence (FR-17, Section 21), shown on the panel's Sensors screen (Section 16).
- Negative / accepted trade-off:
  - A new sensor gives no benefit to scoring until an administrator approves it (Section 12.4).
  - Events received before approval are not re-scored retroactively (Section 12.4, a simplicity
    choice).
  - Approval is a manual step; adding many sensors at once (QS-04) means one approval per sensor.
  - Status changes reach the engine through the `sensor:{id}:status` cache. Decided in #104
    (spec 2.7): the cache is write-through, so an approval, disable or quarantine takes effect on
    the next event; the 60 s TTL only bounds staleness if both the cache write and the delete
    fail.
  - Quarantine does not protect against a sensor that is compromised after approval; T-02 stays a
    medium, accepted risk, mitigated by other means (Section 19).
  - The periodic `OFFLINE` check runs on one engine instance per run (PostgreSQL advisory lock,
    conditional updates; Section 12.3, decided in #104).
- Affected quality attributes: security (+, NFR-09), modifiability (+, NFR-04), availability
  during change (+, NFR-06), observability (+, sensor health), onboarding speed (−, manual
  approval), consistency (−, status cache delay).
- Dissenting view: none recorded. No decision meeting was held; the owner answered the review questions in writing on 2026-10-22 and the team lead accepted the decision (`docs/meetings/2026-10-22-adr-decisions.md`).
- Amendment (2026-10-31, team lead, from the review of #121; spec 2.22): metadata change in
  `OFFLINE` also quarantines, in `DISABLED` only alerts, in `QUARANTINED` updates the stored
  metadata; approval confirms the declared zone; `reject` is possible from every state and leaves
  revoking the broker credentials to `make sensor-revoke` (no broker rights for the panel); a
  rejected `sensor_id` is never reused; registry transitions write audit rows.
- Condition for revisiting the decision: QS-09 measures that a fake or quarantined sensor
  influenced a decision; or QS-04 shows that the approval step makes adding sensors impractical.
