# ADR-005: Time-limited, escalating blocks enforced with the `ipset` timeout

- **Status:** Accepted (2026-10-22, team lead)
- **Date:** 2026-10-05
- **Decision owner:** Enrichment, data and security (Role 3)
- **Related requirements:** FR-11, FR-10, FR-12, NFR-03, NFR-08

## Context
The system writes firewall rules automatically, from a score that is never 100 % certain. A
wrong block (a NAT'ed customer, a reused cloud IP, a poisoned reputation, T-02/T-04) must heal
itself without an analyst, and a persistent attacker must pay more each time it comes back
(FR-11). Two more constraints shape the choice:

- **Where the timer lives.** The action agent is stateless and may be down (Section 21: "Action
  agent crashed"); the gateway may restart (Section 21, ADR-019). A block must not outlive its
  TTL because a process that should have removed it is not running, and an expired block must
  not keep the indicator in `BLOCKED` on the panel.
- **Scale and cost.** Thousands of entries must be matched per packet; Section 9 already uses an
  `ipset` `hash:ip` set with one `iptables` rule. `ipset` supports a per-entry `timeout` that the
  kernel enforces.

Network administrators (Section 3) also asked for reversibility: every block must be removable
from the panel (FR-12) and every change must be traceable (NFR-08).

## Considered Alternatives
1. **Permanent blocks, removed only by an analyst** — simplest; no timers anywhere. Con: every
   false positive is permanent until someone notices; the set only grows; dynamic IPs (CGNAT,
   cloud) end up blocking innocent users weeks later; it contradicts FR-11.
2. **Application-side timer** (the action agent schedules `ipset del` at `expires_at`) — full
   control over the schedule; works with any firewall. Con: the timer is state in a stateless
   service; if the agent is down at `expires_at` the block lives on; two agents would need a
   leader or a distributed lock; a restart needs a scan of the database to rebuild timers.
3. **Kernel-enforced TTL with `ipset add <ip> timeout <s> -exist`, escalating per IP** — the kernel
   removes the entry when the timeout ends even if every service is down; `-exist` makes the
   command idempotent (Section 14), and re-adding refreshes the timeout. The database keeps
   `expires_at` only for the panel and for reconciliation. Con: the set's contents are lost on a
   gateway restart (ADR-019), so blocks must be re-applied with their remaining TTL; the timeout
   is capped by `ipset` (2147483 s, far above our 24 h maximum).

## Decision
Alternative 3. Every block carries a TTL that the kernel enforces; the TTL doubles for each
previous block of the same IP: `ttl = min(initial_seconds × multiplier^block_count,
max_seconds)` with `1 h × 2^n`, capped at 24 h (`policy.yaml > ttl`, Section 17.2). Removing the
timer from our processes is the one choice that keeps "the block ends on time" true when our
own components fail.

Details that follow from the decision:

- The engine computes the TTL (Section 13.4) and puts it on the `BlockCommand`; the action agent
  only executes it. `block_count` is read from `indicators.block_count` (incremented by the
  action agent after a successful `BLOCK`).
- Block: `ipset add threatnet_block <ip> timeout <ttl> -exist`. Unblock:
  `ipset del threatnet_block <ip> -exist` (idempotent, ADR-019).
- The action agent writes `actions.expires_at = executed_at + ttl`. A periodic sweep moves
  indicators whose last block has expired from `BLOCKED` to `EXPIRED` (Section 14). The sweep
  never touches the firewall; the kernel already did.
- After a gateway restart the action agent re-applies every unexpired block with its **remaining**
  TTL (`expires_at − now`), as required by the Section 21 "Gateway restarted" row.
- A manual block from the panel uses the TTL the analyst gives (`POST /api/blocks`); a manual
  unblock sends `UNBLOCK` and moves the indicator to `MONITORING`. Neither resets `block_count`,
  so a repeat offender still escalates.

## Consequences
- Positive: false positives heal themselves within at most 24 h; no timer state in any service;
  idempotent commands make redelivery harmless; the escalation is configuration, not code.
- Negative / accepted trade-off:
  - A determined attacker gets a window after each expiry; the doubling TTL and the
    `repeat_offender_bonus` (Section 13.3) shorten the path to the next block, but it is not zero.
  - Blocks are lost when the gateway restarts until the action agent reconciles (ADR-019); the
    panel may show `BLOCKED` for a few seconds while the set is empty.
  - The panel's remaining-TTL column is computed from `expires_at`, not read from the kernel; a
    manual `ipset` change on the gateway is invisible to the panel.
  - `block_count` never decreases. An IP that misbehaves once a month reaches the 24 h cap after
    five blocks. Accepted for the prototype; a decay window is in the backlog if lab tests show it
    matters.
- Affected quality attributes: correctness (+, self-healing), availability (+, no single timer
  owner), traceability (+, `expires_at` and actor on every action), simplicity (−, reconciliation
  after gateway restart).
- Dissenting view: none recorded. No decision meeting was held; the owner answered the review questions in writing on 2026-10-22 and the team lead accepted the decision (`docs/meetings/2026-10-22-adr-decisions.md`).
- Condition for revisiting the decision: the firewall moves to a product without per-entry
  timeouts (then alternative 2 behind the `FirewallAdapter` interface), or lab tests show that the
  24 h cap is too short to stop repeat offenders.
