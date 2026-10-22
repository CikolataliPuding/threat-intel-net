# ADR-001: Distributed sensors + centralized analysis topology

- **Status:** Accepted (2026-10-22, team lead)
- **Date:** 2026-09-22 (draft), revised 2026-10-17
- **Decision owner:** Team lead (Role 1)
- **Related requirements:** FR-01, FR-06, FR-08, FR-09, FR-13, NFR-02, NFR-04, NFR-09, NFR-10;
  threats T-01, T-02, T-09 (Section 19)

## Context
Sensors have to sit where attackers are: in the DMZ next to real internet-facing servers and in
every internal segment (Section 9.2). Where the *thinking* happens — correlating events, asking
external intelligence, scoring and deciding — is a separate choice, and it is constrained by:

- **Cross-sensor correlation is part of the score.** The `spread` component (Section 13.3) is the
  number of distinct sensors that saw the IP in the last 10 minutes: 1 → 0, 2 → 60, 3+ → 100. It
  carries 25 % of the weight, and in the Section 13.3 worked example a third sensor is what moves
  an IP from `PENDING_APPROVAL` (79) to `AUTO_BLOCK` (89). Any topology must be able to see all sensors'
  events for one IP within seconds.
- **A single sensor must not be enough to block.** T-02 (a compromised real sensor) is mitigated
  because one sensor alone gives `spread = 0` and at most an approval request. That only holds if
  the component that decides is not the sensor itself.
- **Sensors are the least trusted part of the system.** They are exposed to attackers by design
  (T-09: a honeypot may be escaped) and could be fake (T-01). Giving them decision logic, API keys
  or firewall rights would turn a compromised honeypot into a compromised firewall.
- **External intelligence is a shared, scarce resource.** AbuseIPDB and VirusTotal free quotas
  (Section 13.2, Section 23) must be shared across all sensors, cached once per IP and protected
  by one rate limiter (ADR-006).
- **One policy, one audit trail.** Every decision must carry the policy version it used
  (Section 17.3) and be traceable from action to event (NFR-08); analysts work from one panel
  (FR-13).
- **Growth without code changes.** Sensors go from 3 to 10 (NFR-04) and new sensor types are
  added while the system runs (NFR-06).
- **Team and timeline.** Five students, twelve weeks, one Docker host (PROJECT_PLAN, Section 5).

## Considered Alternatives
1. **Fully peer-to-peer network** — every sensor node scores and decides; nodes exchange
   sightings with a gossip protocol and agree on blocks.
   - Pros: no central component; keeps working when any node fails; scales out by adding nodes.
   - Cons: a consistent score needs every node to see every other node's sightings in time;
     conflicting decisions (one node blocks, another doesn't) need a consensus or reconciliation
     protocol; every node needs API keys and firewall access, so T-01/T-09 get much worse; quota
     sharing and a single audit chain become distributed problems; far beyond the course
     timeline.
2. **Local analysis on every node** (the Fail2ban model, Section 32) — each sensor scores the IPs
   it sees and blocks locally or reports a verdict.
   - Pros: simplest; lowest latency; no dependency on a central service.
   - Cons: `spread` cannot be computed at all, so cross-sensor correlation is lost; a single
     compromised sensor can block on its own (T-02 without mitigation); each node spends its own
     quota and keeps its own cache; policy changes must be rolled out to every sensor; there is
     no one place to audit decisions.
3. **Hierarchical: one aggregator per zone, a central coordinator above** — DMZ and internal
   sensors report to their zone's analyser; zone analysers report to a central one.
   - Pros: zone-local decisions keep working if the centre fails; less traffic over long links.
   - Cons: spread across zones still needs the centre; two analysis tiers to build, version and
     keep consistent; only pays off with many sites, which the prototype does not have.
4. **Distributed sensors + centralized analysis** — sensors capture, mask, normalize and buffer;
   one analysis engine correlates, enriches, scores and decides; an action agent enforces at
   the perimeter gateway.
   - Pros: correlation and `spread` come for free; decisions, quota, cache, policy and audit live
     in one place; sensors stay thin and hold no secrets that can block anything; simple to
     build and to explain.
   - Cons: the centre is a single point of failure and a throughput bottleneck; every event takes
     one extra network hop.

## Decision
Alternative 4: sensors are distributed, analysis is centralized, because it is the only option
in which the `spread` component exists and a single (possibly compromised) sensor cannot cause a
block on its own.

Responsibilities follow from it:

| Where | Does | Never does |
|---|---|---|
| Sensor + sensor agent (edge) | Capture interactions; normalize to `RawEvent` (ADR-013); mask passwords (Section 20.2); buffer while the broker is down (FR-02); send heartbeats | Score, decide, call external APIs, touch the firewall |
| Analysis engine (centre) | Validate, deduplicate, take zone and status from the registry, enrich, score, decide, persist, publish (Section 13) | Trust a sensor's claim about its own zone or status (Rule 14) |
| Action agent + gateway (perimeter) | Re-check the whitelist, apply time-limited blocks (Section 14, ADR-005) | Decide whether to block |

The single-point-of-failure risk is handled by the decisions this one depends on, not by
distributing the analysis:

- a durable broker queue between sensors and the engine, so a stopped engine loses nothing
  (ADR-002, NFR-02);
- a stateless engine running as two competing instances, so one can be replaced while the other
  works (ADR-012, NFR-06);
- the sensor agents' local buffer for broker outages (ADR-016).

## Consequences
- Positive:
  - Cross-sensor correlation and a consistent, explainable score for every IP (FR-08, NFR-08).
  - A compromised or fake sensor can at most push an IP into the approval queue; it cannot block
    (T-01, T-02, NFR-09). The one exception is an IP that was blocked before, where the
    repeat-offender bonus lets one sensor reach the threshold (ADR-004). Honeypots hold no API
    keys and no firewall rights (T-09, T-10).
  - One quota, one cache, one rate limiter for external intelligence (ADR-006).
  - One policy version and one audit chain for every decision (Section 17.3, ADR-014).
  - Adding a sensor needs credentials and a container, not a change to any other component
    (NFR-04).
- Negative / accepted trade-off:
  - **Single point of failure:** if both engine instances and the broker are down, nothing is
    decided; existing blocks keep working until their TTL ends (Section 21). Mitigated as above;
    broker and database clustering are out of scope (Section 18.5, ATAM risk R-04).
  - **Throughput bottleneck:** every event passes the centre. Sized for 200 events/s sustained and
    1000 events/s peaks buffered by the queue (Section 23, QS-12); beyond that the engine is
    scaled by adding instances, not by changing the topology.
  - **Latency:** one extra hop (sensor → broker → engine) on the detection→block path; must stay
    inside NFR-01 (mean < 10 s, p95 < 15 s), measured by QS-01.
  - **Not multi-site:** the centre assumes one organization and one network; the MSSP scenario
    (Section 3) would need Alternative 3 or a federation layer.
- Affected quality attributes: correctness (+), security/integrity (+), traceability (+),
  simplicity (+), availability (−, mitigated by ADR-002/012/016), performance (−, one hop).
- Dissenting view: none recorded. No decision meeting was held; the owner answered the review questions in writing on 2026-10-22 and the team lead accepted the decision (`docs/meetings/2026-10-22-adr-decisions.md`).
- Condition for revisiting the decision: sensors spread across many organizations or sites
  (MSSP); QS-01 shows the central hop breaks NFR-01; or QS-12 shows two engine instances cannot
  keep up with the design load.
