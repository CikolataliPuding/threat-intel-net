# ADR-020: Command channel between the action agent and the gateway

- **Status:** Proposed
- **Date:** 2026-10-05
- **Decision owner:** Enrichment, data and security (Role 3), with Infrastructure (Role 2)
- **Related requirements:** FR-10, FR-11, NFR-01, NFR-03; threats T-06, T-09, T-11; ADR-005, ADR-019

> **Numbering:** 020 is a proposal, following ADR-019; the team lead is asked to confirm it.

## Context
ADR-019 places enforcement in a gateway container (`ipset` + `iptables`) and explicitly leaves
open *how* the action agent triggers it, because that shapes the action agent (Role 3). The lab
compared three mechanisms (ADR-019, "How the action agent triggers the gateway"):

- (a) the agent shares the gateway's network namespace — works, but after a gateway restart the
  agent stayed in the dead namespace and `ipset add` returned 0 while changing nothing;
- (b) a command receiver inside the gateway, reachable only on `mgmt_net` — works with a
  capability-free caller, unreachable from the attacker network; the lab stub has no
  authentication;
- (c) `docker exec` / docker.sock — rejected: root-equivalent on the host (T-09, T-11).

The agent also needs to know when the gateway has restarted, because the set is empty afterwards
(Section 21, "Gateway restarted") and blocks must be re-applied with their remaining TTL
(ADR-005).

## Considered Alternatives
1. **Shared network namespace** (mechanism a) — no protocol to design. Con: silent loss of
   blocks after a gateway restart (observed), NET_ADMIN in the agent, agent and gateway lifecycles
   coupled.
2. **HTTP command receiver on `mgmt_net` with a shared bearer token** (mechanism b) — the agent
   needs no capability; the receiver validates input and runs exactly two fixed `ipset` commands;
   a `boot_id` in the health answer makes restarts visible. Con: one more small service to keep
   running inside the gateway; a static token.
3. **Commands over RabbitMQ to a consumer inside the gateway** — reuses the broker and its users.
   Con: the gateway becomes a broker client (credentials, TLS, reconnects inside the firewall
   container); the result of the `ipset` call comes back asynchronously, which complicates the
   retry/`BLOCK_FAILED` logic in Section 14.

## Decision
Alternative 2: the action agent calls a minimal HTTP receiver in the gateway over `mgmt_net`.

Protocol (JSON, `Authorization: Bearer <GATEWAY_TOKEN>` on every request):

| Request | Gateway runs | Answer |
|---|---|---|
| `POST /block {"ip", "ttl_seconds"}` | `ipset add threatnet_block <ip> timeout <ttl> -exist` | `200 {"rc": 0}` or `500` |
| `POST /unblock {"ip"}` | `ipset del threatnet_block <ip> -exist` | `200 {"rc": 0}` or `500` |
| `GET /health` | — | `200 {"boot_id": "<uuid per container start>", "rules_loaded": true}` |

Rules:
- The receiver binds to its `mgmt_net` address only; `FORWARD` policy DROP keeps it unreachable
  from `attacker_net` (observed in ADR-019).
- The receiver parses the IP with `ipaddress` and builds the command as an argument list (no
  shell). A missing or wrong token → `401`, logged without the token.
- `boot_id` changes on every gateway start; `rules_loaded` is false until the set and the DROP
  rule exist. The gateway healthcheck uses the same endpoint (ADR-019 startup race).
- The agent (`IpsetFirewallAdapter`) treats any non-200 or transport error as a failure → three
  retries (1, 2, 4 s) → `BLOCK_FAILED` (Section 14). It polls `/health` every
  `GATEWAY_CHECK_INTERVAL_S` and re-applies active blocks when `boot_id` changes.
- New environment variables (Section 17.1): `GATEWAY_URL` (action-agent),
  `GATEWAY_TOKEN` (action-agent and gateway), `GATEWAY_CHECK_INTERVAL_S` and
  `EXPIRY_SWEEP_INTERVAL_S` (action-agent).

## Consequences
- Positive: no capabilities and no host access in the action agent; restarts of either side are
  independent and detected; the firewall stays behind the `FirewallAdapter` interface
  (`dryrun` for tests); every command result is synchronous, so the retry logic stays simple.
- Negative / accepted trade-off:
  - A static shared token; anyone on `mgmt_net` with the token can block or unblock. Accepted for
    the lab (mgmt_net is already trusted for the broker and database); mTLS is the production
    upgrade.
  - Plain HTTP on `mgmt_net` until TLS is enabled for the other services (weeks 6–7).
  - One more process in the gateway container (Role 2) that must not crash; if it does, blocks
    already in the set keep working until their TTL ends, new blocks fail and raise alerts.
- Affected quality attributes: security (+), availability during change (+), simplicity (−,
  small protocol to maintain).
- Dissenting view: _to be recorded in the decision meeting._
- Condition for revisiting the decision: the gateway moves to a firewall product with its own API
  (then a new `FirewallAdapter`), or the lab adopts mTLS for all `mgmt_net` traffic.
