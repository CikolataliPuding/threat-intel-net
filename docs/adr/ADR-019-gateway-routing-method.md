# ADR-019: Gateway routing method (gateway container vs. `DOCKER-USER` chain)

- **Status:** Proposed
- **Date:** 2026-10-02
- **Decision owner:** Infrastructure and sensors (Role 2)
- **Related requirements:** FR-09, FR-10, FR-11, NFR-01, NFR-03, NFR-09

> **Numbering:** 019 is a proposal. ADR-001 and ADR-018 exist and 002–017 are reserved in
> PROJECT_SPEC Section 35.1; the team lead is asked to confirm the number.
> **Evidence:** every "observed" statement below refers to `gateway/lab/TEST_LOG.md`
> (one session, one machine: Windows 11, Docker Desktop 29.8.1 on WSL2, kernel 6.18.40.1).

## Context
PROJECT_SPEC Sections 9 and 36 leave open where blocks are enforced: in a gateway container that
routes `attacker_net` → `dmz_net` (FORWARD chain + `ipset`), or in the host's `DOCKER-USER`
chain. PROJECT_PLAN lists "gateway routing complexity in Docker" as a schedule risk with
`DOCKER-USER` as the fallback. The choice is constrained by:

- **Source IP preservation.** The indicator is the source IP (Section 2). If honeypots do not see
  the real attacker address, scoring and blocking have nothing to work on; and
  `policy.yaml > whitelist_static` contains a gateway address (`172.21.0.1/32`), so an address
  rewritten to the gateway would be whitelisted (FR-10 would then suppress every block).
- **Privilege isolation.** T-09 (honeypot as a jump point) and T-11 (system blocks its own
  infrastructure) argue against giving honeypots capabilities or giving the action agent host
  access.
- **TTL semantics.** FR-11 / ADR-005 rely on `ipset` per-entry timeouts; Section 14 requires
  idempotent commands.

Both options were built as throwaway labs under `gateway/lab/` and put through the same checks.
Preflight: `ipset` v7.24 and `iptables` 1.8.13 (nf_tables) work inside a container with
NET_ADMIN, and fail with `Operation not permitted` without it.

## Considered Alternatives
1. **Option A: gateway container routing** (spec default) — a container on `attacker_net`,
   `dmz_net` and `mgmt_net` with NET_ADMIN and `ip_forward=1`; attackers route DMZ traffic
   through it; `FORWARD` has policy DROP, the `threatnet_block` set rule first, then
   ESTABLISHED, then `attacker_net → dmz_net`.
   - Observed pass: traffic path through the gateway; target sees the real attacker IP
     (172.30.0.15 / .16, no NAT); block with TTL; TTL expiry (entry gone after 20 s); manual
     unblock; established connection stops receiving within ~1 s of the block; attacker cannot
     reach a `mgmt_net` host, the gateway's own addresses, or the command receiver; the honeypot
     stand-in cannot initiate connections through the gateway; an attacker without the route
     cannot bypass the gateway (Docker's own isolation drops it).
   - Observed problems: (i) a gateway restart re-creates the rules but empties the set, so every
     active block is lost; (ii) interface names changed across the restart (`eth1` → `eth0`), so
     rules must resolve interfaces by subnet; (iii) the honeypot's return route has to be added
     by a one-shot NET_ADMIN helper in the honeypot's namespace, and is lost when the honeypot
     restarts; (iv) `internal: true` on `dmz_net` breaks forwarding (the host's `DOCKER-INTERNAL`
     chain dropped the forwarded packets), so it cannot be used to cut honeypot egress.
   - Privileges: NET_ADMIN on the gateway, the attacker containers and the short-lived route
     helper. No privileged mode, no host namespace, no docker.sock.
2. **Option B: host `DOCKER-USER` chain** (spec fallback) — no gateway container; the set and
   the DROP rule live in the host (here: Docker Desktop VM) network namespace.
   - Unchanged topology: **fails at the first check.** Attacker → target timed out
     (`curl_rc=28`); the host's `DOCKER` chain counted the drop
     (`DROP all -- !br-… br-…`). Docker does not forward between two bridge networks.
   - With a published port (topology change): traffic flows and block / TTL expiry / unblock /
     established-connection checks pass, but **the target sees `172.31.0.1` for every attacker**
     (host masquerade between bridges). Partial success only: enforcement works, detection does
     not. The published port was also reachable from the Windows host (`127.0.0.1:18080`).
   - With the attacker attached to `dmz_net` (topology change): source IP preserved and the block
     works, but only because `bridge-nf-call-iptables=1` on this machine, and `attacker_net`
     no longer exists as a separate zone.
   - A Docker Desktop restart removed both the set and the DROP rule; nothing re-creates the rule.
   - Privileges: any process that manages the set needs the host network namespace plus
     NET_ADMIN, which allows editing all of Docker's firewall rules. `DOCKER-USER` on Docker
     Desktop already holds Docker's own rules, beginning with `-i eth0 -j ACCEPT`.
   - Not tested: native Linux Docker, Docker Desktop on macOS, the docker.sock mechanism.

Comparison (observed unless marked):

| Criterion | Option A | Option B |
|---|---|---|
| Setup complexity | One container, one entrypoint script, two static routes; up in ~2 s | No container, but no working variant without a topology change |
| Architectural fit (ADR-001, Section 9) | Matches the spec topology and zones | Needs published ports or a shared network |
| Programmatic triggering | Works with NET_ADMIN in the gateway namespace or a receiver on `mgmt_net` | Needs host network namespace + NET_ADMIN |
| Debuggability | `docker exec gateway iptables -L -v`, `conntrack`, `tcpdump` in one place | Rules mixed with Docker's own chains inside the VM |
| Privilege isolation | Confined to container namespaces | Host-level firewall access |
| Source IP preservation | Pass | Fail (published port) / pass only on a shared network |
| Restart behaviour | Rules back in ~4 s, set empty | Set and rule both gone |
| Topology impact | None | Changes it |
| Portability | Depends only on kernel ipset support (assessment; one machine tested) | Depends on host firewall layout and `bridge-nf` setting (assessment; one machine tested) |

## Decision
Option A, the gateway container, because it is the only variant that passed every enforcement
check **and** kept the attacker's source IP visible to the honeypot without changing the
Section 9 topology.

Option B is rejected for a concrete reason: in the unchanged topology the very first check
failed (attacker → target timed out, dropped by Docker's `DOCKER` chain), and the published-port
workaround made the target see `172.31.0.1` for every attacker, which removes the indicator the
whole pipeline is built on.

How the action agent triggers the gateway is **not decided here** (it shapes the action agent,
Role 3). What was observed:

| Mechanism | Result | Assessment |
|---|---|---|
| (a) agent shares the gateway network namespace | Works. After a gateway restart the agent stayed attached to the dead namespace: `ipset add` returned rc=0 and changed nothing | Not recommended without a guard: silent loss of blocks, and agent restarts become coupled to the gateway |
| (b) command receiver inside the gateway on `mgmt_net` | Works with a capability-free caller; unreachable from the attacker | Recommended direction; needs authentication and an agreed protocol (the test stub has none) |
| (c) docker exec / docker.sock | `docker exec` works from the host; docker.sock mount not tested | Rejected: docker.sock in the agent is root-equivalent on the host (T-09, T-11) |

## Consequences
- Positive: Spec topology stays as written; honeypots report real source IPs; `ipset` timeout
  provides the TTL (ADR-005); the block rule also cuts established sessions; all firewall
  privilege stays inside the gateway namespace; `FORWARD` policy DROP gives `mgmt_net` isolation
  and blocks honeypot-initiated traffic through the gateway.
- Negative / accepted trade-off:
  - Blocks do not survive a gateway restart while the database still says `BLOCKED`. A
    reconciliation step (re-apply active blocks with their remaining TTL when the gateway comes
    up) is required; `ipset save`/`restore` worked in the lab but restores the saved timeout, not
    the remaining one. "Gateway restarted" is missing from the Section 21 table and must be added
    before it is coded (Rule 16).
  - The return route in each honeypot needs a one-shot NET_ADMIN helper and must be re-applied
    whenever a honeypot restarts. On the test machine traffic also worked without the route, via
    an asymmetric reply path through the Docker bridge; this must not be relied on.
  - Honeypot egress through Docker's default route is not controlled by the gateway unless the
    helper also points the default route at the gateway (tested, works). `internal: true` is not
    an alternative.
  - Attacker containers need NET_ADMIN for their route (already stated in Section 9).
  - `ipset del <ip>` as written in Section 9 returns an error when the entry is absent; the
    unblock command must be `ipset del <ip> -exist` to meet the idempotency rule of Section 14.
  - The gateway must not masquerade, and `whitelist_static` must be aligned with the final lab
    subnets (the current `172.21.0.1/32` does not correspond to an address in this experiment).
  - Startup race: Docker sets `ip_forward=1` (compose `sysctls`) when the container is created,
    and a new network namespace starts with `FORWARD` policy ACCEPT; the entrypoint sets the
    policy to DROP only after resolving interfaces and creating the set. Until then the gateway
    forwards unfiltered. The length of this window was not measured (TEST_LOG A7). The real
    gateway needs a "rules loaded" healthcheck, and dependent services (honeypots, the route
    helper, the action agent) must wait for it (`depends_on: condition: service_healthy`).
- Affected quality attributes: Correctness (+, real source IPs), security (+, no host access;
  −, unfiltered forwarding until the rules are loaded), availability (−, blocks lost on gateway restart until reconciliation exists), simplicity
  (−, route helper per honeypot), portability (not established beyond one machine).
- Condition for revisiting the decision: Option A fails on another team member's machine
  (native Linux or macOS); the lab moves off a single Docker host; or the trigger mechanism
  chosen for the action agent turns out to need host access anyway.
