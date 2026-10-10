# §5 Use Case Flows

Actors: Attacker (indirect; does not use the system, triggers it), Sensor, SOC Analyst, Administrator (admin), External Intelligence Service, Firewall, Scheduler (TTL and timeouts).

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

---

## UC-01: Record an attack interaction

* **Precondition:** The sensor is `ACTIVE` or `QUARANTINED`; the sensor agent and the message broker are running.
* **Trigger:** An attacker interacts with a honeypot (SSH or HTTP).
* **Main flow:**
   1. The sensor captures the interaction; the agent publishes it as a `RawEvent` to the message broker.
   2. The engine validates, normalizes and deduplicates the event.
   3. The engine takes the sensor's status and zone from the sensor registry.
   4. The engine stores the event and links it to the indicator.
   5. Scoring continues with UC-02.
* **Alternative flows:**
   * 1a. Message broker unreachable → the agent buffers the events on local disk and sends them when the broker is back.
   * 2a. Event is invalid → rejected, error logged.
   * 2b. Event is a duplicate → discarded, no second record is made.
   * 3a. Sensor is unknown or its credentials are revoked → event rejected, rejection logged.
   * 3b. Sensor is `QUARANTINED` → the event is stored and shown for review but does not affect scoring.
* **Postcondition:** Event stored and linked to its indicator; scoring continues only for `ACTIVE` sensors.

## UC-02: Automatically block a threat

* **Precondition:** The sensor is `ACTIVE`; the action agent and the gateway are running.
* **Trigger:** An event from a sensor pushes the indicator's score above the high threshold.
* **Main flow:**
   1. The sensor captures the event; the agent publishes it as a `RawEvent`.
   2. The engine normalizes the event and takes the zone and status from the sensor registry.
   3. The engine enriches the IP (cache → internal sources → AbuseIPDB → VirusTotal if needed).
   4. The engine computes the score; score ≥ 80 and zone `dmz`.
   5. The engine records the decision with its breakdown and publishes a `BlockCommand`.
   6. The action agent checks the whitelist again and adds the IP to `ipset` with a TTL.
   7. The panel shows the block in the live stream; the audit log is written.
* **Alternative flows:**
   * 3a. External service unreachable → `completeness=partial`, score computed from the remaining components.
   * 4a. Score 50–79 → continue with UC-03.
   * 4b. Zone `internal` → `ALERT` is produced, continue with UC-11.
   * 6a. IP is whitelisted → action `skipped_whitelisted`, warning to the administrator (means there is a bug in the engine).
   * 6b. `ipset` command fails → 3 retries, then `failed` and an alert.
* **Postcondition:** IP blocked, `indicators.state = BLOCKED`, audit log chain complete.

## UC-03: Evaluate a pending decision

* **Precondition:** At least one decision is in `PENDING_APPROVAL`; the analyst is logged in.
* **Main flow:**
   1. The analyst opens the approval queue; decisions are listed by score.
   2. The analyst opens a decision and sees the score breakdown, event timeline and enrichment results.
   3. The analyst clicks "Approve"; the system produces a `BlockCommand` with `actor=analyst:<name>`.
   4. The block is applied, the audit log is written.
* **Alternative flows:**
   * 3a. The analyst rejects → indicator `MONITORING`, a rejection reason is mandatory.
   * 3b. While the analyst is deciding, new events push the score to ≥ 80 → the system blocks automatically, the approval screen shows "already blocked".
   * 3c. The decision stays unanswered for 4 hours → drops to `MONITORING` and is marked "timed out".
* **Postcondition:** Decision `approved` / `rejected` / `expired`.

## UC-04: Manually block / unblock

* **Precondition:** The analyst is logged in; the indicator exists.
* **Main flow:**
   1. The analyst opens the indicator.
   2. The analyst selects "Block" or "Unblock" and enters a reason.
   3. For a block, the panel backend checks the whitelist.
   4. The panel backend sends a `BlockCommand` (block) or `UNBLOCK` (unblock) with `actor=analyst:<name>`.
   5. The action agent checks the whitelist again (block only) and adds the IP to `ipset` with a TTL, or removes it.
   6. The panel shows the result; the audit log is written.
* **Alternative flows:**
   * 2a. The reason is empty → the system asks for it; nothing is sent.
   * 3a. IP is whitelisted → block is refused, the analyst is informed.
   * 5a. IP is whitelisted at the action agent → action `skipped_whitelisted`, warning to the administrator.
   * 5b. `ipset` command fails → 3 retries, then `failed` and an alert.
   * 5c. IP is already in the requested state → no change, the analyst is informed.
* **Postcondition:** `indicators.state = BLOCKED` (block) or `MONITORING` (unblock); the action is in the audit log with the analyst and the reason.

## UC-05: Inspect indicator history and decision rationale

* **Precondition:** The analyst is logged in.
* **Main flow:**
   1. The analyst searches for an indicator (IP).
   2. The system shows the indicator detail: events, state changes and decisions in time order.
   3. The analyst opens a decision.
   4. The system shows the score breakdown, enrichment results, `completeness`, the actor and the time, from the audit log.
* **Alternative flows:**
   * 1a. No indicator found → the panel shows "no records".
   * 4a. `completeness=partial` → the missing components are marked "unavailable".
* **Postcondition:** No data is changed; the audit log is read-only.

## UC-06: Manage the whitelist

* **Precondition:** The administrator is logged in.
* **Main flow:**
   1. The administrator opens the whitelist.
   2. The administrator adds or removes an entry (IP or range) and enters a reason.
   3. The system validates the entry.
   4. The system saves it and writes the audit log.
   5. The panel backend, the engine and the action agent use the new list from the next decision on.
* **Alternative flows:**
   * 2a. The reason is empty → the system asks for it.
   * 3a. Entry is invalid or already exists → rejected with a message.
   * 3b. Entry is in `whitelist_static` → it cannot be removed from the panel; it is changed only in `policy.yaml`.
* **Postcondition:** Whitelist updated; whitelisted addresses are never blocked.

## UC-07: Add and approve a new sensor

* **Precondition:** The administrator is logged in.
* **Main flow:**
   1. The administrator issues sensor-specific credentials with `make sensor-add NAME=ssh-04 TYPE=honeypot_ssh ZONE=dmz`.
   2. The sensor container is started with these credentials; no other component is restarted.
   3. The sensor sends its first heartbeat; the system registers it as `QUARANTINED` and a notification appears on the panel.
   4. The administrator reviews the sensor's metadata and first events on the panel and clicks "Approve".
   5. The sensor becomes `ACTIVE`; its subsequent events count toward scoring with full weight.
* **Alternative flows:**
   * 4a. The administrator rejects → sensor `REJECTED`, credentials revoked.
   * 3a. Heartbeat metadata differs from the registry (e.g. type changed) → sensor back to `QUARANTINED`.
* **Postcondition:** Sensor `ACTIVE` or `REJECTED`; the operation is in the audit log.

## UC-08: Update the policy configuration

* **Precondition:** The administrator can edit `policy/policy.yaml`; the engine is running.
* **Main flow:**
   1. The administrator edits `policy/policy.yaml` and increases `version`.
   2. The administrator runs `make policy-reload` (or the engine detects the file change).
   3. The engine validates the file.
   4. The engine loads the new policy; it applies from the next evaluation.
   5. The engine writes the new version to `config_versions`.
* **Alternative flows:**
   * 3a. File is invalid → the old policy stays active and an alert is raised.
   * 3b. `version` is not greater than the current one → the load is rejected, the old policy stays.
* **Postcondition:** The new policy is active and recorded in `config_versions`; decisions already made are not changed.
* **Note:** The panel only reads the configuration (`GET /api/config`); it does not edit it.

## UC-09: Block expiry

* **Precondition:** At least one active block exists in `ipset`; the action agent is running.
* **Trigger:** The `ipset` timeout of a block ends.
* **Main flow:**
   1. The kernel removes the entry from `ipset` when its timeout ends.
   2. The action agent's periodic sweep finds the indicators whose block has expired.
   3. The action agent moves the indicator to `EXPIRED`.
   4. The action agent writes the audit row (`actor=system`).
* **Alternative flows:**
   * 1a. The gateway restarted → active blocks are re-applied with the remaining TTL.
   * 2a. No expired block → the sweep ends, nothing is done.
   * 3a. The IP reaches the block threshold again (repeat offender) → a new block starts with UC-02 with a longer TTL.
* **Postcondition:** The entry is gone from `ipset`, `indicators.state = EXPIRED`, the audit row is written.

## UC-10: Monitor system and sensor health

* **Precondition:** The analyst is logged in.
* **Main flow:**
   1. The analyst opens the health page.
   2. The system shows the status of each component.
   3. The system shows each sensor with its state, last heartbeat and event rate.
   4. The analyst opens a sensor or component with a problem and sees its recent errors.
* **Alternative flows:**
   * 2a. A component does not respond → it is shown as unhealthy with the time of the last contact.
   * 3a. A sensor's heartbeat stops → an "offline" alert is raised and the sensor is shown as offline.
* **Postcondition:** No data is changed; offline alerts are visible on the panel.

## UC-11: Respond to an internal-network detection

* **Precondition:** A sensor in the `internal` zone is `ACTIVE`; the analyst is logged in.
* **Trigger:** Contact with a honeypot in the `internal` zone.
* **Main flow:** The system produces an `ALERT` regardless of score and shows it at the top of the panel in red. The analyst identifies the source machine and starts the organization's incident response procedure (a step outside the system).
* **Alternative flows:**
   * 1a. The source machine cannot be identified → the analyst passes the available data (IP, time, sensor) to the incident response procedure.
* **Postcondition:** `ALERT` recorded and shown on the panel; no block is applied; the audit log is written.
* **Note:** A block on the perimeter firewall has no effect on an attacker inside; internal isolation is out of scope (FR-20).

---

## Use case diagram (PlantUML source)

```plantuml
@startuml
left to right direction
actor "Attacker" as AT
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
AT ..> U1 : triggers (indirect)
S --> U1
S --> U7
U1 ..> U2 : <<include>>
U3 ..> U2 : <<extend>>\n(score 50-79)
U11 ..> U2 : <<extend>>\n(zone internal)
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
