# ADR-010: Action determined by sensor zone (`internal` → `ALERT`)

- **Status:** Accepted (2026-10-22, team lead)
- **Date:** 2026-10-17
- **Decision owner:** Team lead (Role 1)
- **Related requirements:** FR-09, FR-16, FR-20 (Won't); NFR-09; threat T-12; UC-11

## Context
Sensors live in two zones (Section 9.1): the DMZ, which attackers reach from the internet, and the
internal network, where a contact means someone is already inside. The two differ in every way
that matters for the response:

- **Signal value and volume.** A DMZ honeypot sees mass scanners and botnets all day; an internal
  honeypot should see nothing at all. One internal contact is a high-value signal of lateral
  movement or an insider (Section 9.1).
- **The score does not work inside.** Internal sources are private IPs, so external reputation is
  never asked (FR-06), and an insider usually touches one honeypot, so `spread` is 0. In a real
  deployment, with reputation excluded and the weights renormalized (Section 13.3), even a
  *successful login* to an internal honeypot scores `0.615 × 70 ≈ 43` → `MONITOR`. (In the lab the
  mock adapter gives private IPs a reputation, but an unknown internal machine would have none.)
  A score-based policy would discard the most valuable signal the system can get.
- **A perimeter block does not stop an insider.** Internal traffic never crosses the perimeter
  gateway (Section 9, ADR-019), so blocking the source there has no effect on the attack; it would
  only cut the source machine's internet access, which is often a real employee's laptop.
- **Isolation is out of scope.** Quarantining an internal machine (NAC, micro-segmentation) is
  FR-20 (Won't, PROJECT_PLAN Section 3); the response inside has to be a human one.
- **The zone must not be forgeable.** If a sensor could claim to be internal, a compromised DMZ
  sensor could flood the panel with high-priority alerts (T-12).

## Considered Alternatives
1. **One score-based policy for every zone** — the same thresholds everywhere.
   - Pros: one rule set, nothing zone-specific to build or test.
   - Cons: internal detections end in `MONITOR` (≈ 43, see above), i.e. the system stays silent
     exactly when an attacker is already inside. Lowering the thresholds for everyone to catch them
     would flood the DMZ path with false positives.
2. **Perimeter block for internal detections too** — treat an internal contact as an
   `AUTO_BLOCK`.
   - Pros: the same action everywhere; looks decisive.
   - Cons: no effect on the attacker's internal movement; cuts a probably-legitimate machine off
     the internet (self-inflicted denial of service); gives a false sense that the incident is
     handled.
3. **Automatic isolation of the internal source** (NAC / switch port shutdown).
   - Pros: the only automatic action that actually stops lateral movement.
   - Cons: out of scope (FR-20); needs integration with network equipment the lab does not have;
     a wrong isolation stops a real person's work.
4. **Zone-dependent action: score-based in the DMZ, a score-independent high-priority `ALERT`
   inside** (this decision).
   - Pros: each zone gets the response that can actually help; the insider signal is never lost;
     no wrong automatic action inside.
   - Cons: no automation inside — a human must respond; the zone becomes security-critical
     configuration.

## Decision
Alternative 4, because inside the network the right action is to wake a human, not to compute a
score that is structurally too low or to block at a firewall the attacker does not pass.

- **Configuration, not code:** `policy.yaml > decision.zone_rules` maps each zone to a behaviour:
  `dmz: score_based`, `internal: alert` (Section 17.2). A new zone (e.g. a separate server segment)
  is a policy line.
- **Rule order** (ADR-004, Section 13.4): the zone rule is rule 3 — after the whitelist (1) and the
  sensor status (2), before any score rule. A whitelisted internal scanner therefore never raises
  an alert, and an internal sensor that is still `QUARANTINED` produces `MONITOR` until an
  administrator approves it.
- **The score is still computed and stored** with the `ALERT` decision, so the analyst sees the
  breakdown and the event timeline (NFR-08, UC-05).
- **What `ALERT` means** (UC-11, Section 16): a high-priority entry at the top of the panel's alert
  screen, in red; indicator state `ALERTED` (Section 24.3) until the analyst closes it
  (`MONITORING`); published on the `alerts` exchange. The analyst identifies the source machine
  and starts the organization's incident response procedure, which is outside the system.
- **The zone comes from the sensor registry, never from the event** (Rule 14, Section 12): it is
  set by the administrator when the sensor is approved; a heartbeat that declares a different zone
  puts the sensor back into quarantine (Section 12.3); `user_id ≠ sensor_id` is rejected (T-12).

## Consequences
- Positive:
  - The highest-value signal — a contact inside the network — always reaches a human, within
    seconds, regardless of score (FR-16).
  - No automatic action that cannot help: no perimeter block for traffic that never reaches the
    perimeter, no self-inflicted outage of an employee's machine.
  - Internal alerts are rare by construction, so they do not add to alert fatigue.
- Negative / accepted trade-off:
  - **No automation inside the network:** the time to contain an insider is the analyst's reaction
    time. Accepted because isolation is out of scope (FR-20); named as future work.
  - **The zone is security-critical configuration:** a DMZ sensor registered as `internal` would
    turn mass-scanner traffic into a stream of high-priority alerts; an internal sensor registered
    as `dmz` would silently score insiders into `MONITOR`. Mitigated by administrator approval of
    every sensor, quarantine on metadata change and the audit log of the approval (ADR-009,
    ADR-014).
  - **The organization's own tools inside** (vulnerability scanner, monitoring) would raise alerts
    on every run; they must be in `whitelist_static` (Section 9.2, principle 6).
  - A quarantined internal sensor raises nothing until approved — the price of NFR-09 for a new
    internal sensor.
- Affected quality attributes: correctness (+, the right action per zone), security (+), usability
  (+, few, meaningful alerts), performance (−, no automatic containment inside).
- Dissenting view: none recorded. No decision meeting was held; the owner answered the review questions in writing on 2026-10-22 and the team lead accepted the decision (`docs/meetings/2026-10-22-adr-decisions.md`).
- Condition for revisiting the decision: isolation (FR-20) comes into scope, or a deployment adds
  zones whose traffic does cross the perimeter gateway (then those zones can be `score_based`).

## Amendment 2026-10-23 (spec 2.10)
Found while implementing the rules: as first written, every event from an internal source raised a
new `ALERT`, so an insider running fifty commands would raise fifty alerts. While an alert for the
IP is still open (`ALERTED`, not yet closed by the analyst), further events produce no new
decision and only update the score; once the analyst closes it (`MONITORING`), the next contact
raises a new alert. Decided by the team lead.
