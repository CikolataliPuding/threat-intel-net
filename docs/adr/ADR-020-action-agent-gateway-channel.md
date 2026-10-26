# ADR-020: Command channel between the action agent and the gateway

- **Status:** Accepted (2026-10-26, team lead)
- **Date:** 2026-10-05 (updated 2026-10-23 with the Role 2 review of #96), accepted 2026-10-26
- **Decision owner:** Enrichment, data and security (Role 3), with Infrastructure (Role 2)
- **Related requirements:** FR-10, FR-11, NFR-01, NFR-03; threats T-06, T-09, T-11; ADR-005, ADR-019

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

Protocol (JSON). `/block` and `/unblock` require `Authorization: Bearer <GATEWAY_TOKEN>`;
`/health` is unauthenticated (see Rules):

| Request | Gateway runs | Answer |
|---|---|---|
| `POST /block {"ip", "ttl_seconds"}` | `ipset add threatnet_block <ip> timeout <ttl> -exist` | `200 {"rc": 0}` · `400` · `401` · `503` · `500` |
| `POST /unblock {"ip"}` | `ipset del threatnet_block <ip> -exist` | `200 {"rc": 0}` · `400` · `401` · `503` · `500` |
| `GET /health` | checks the set and the DROP rule | `200 {"boot_id": "<uuid per container start>", "rules_loaded": true}` · `503 {"boot_id": "…", "rules_loaded": false}` |

Answer codes:

| Code | Meaning | Agent behaviour |
|---|---|---|
| `200` | Command applied | Done |
| `400` | Invalid input: bad IP, bad TTL, malformed JSON | No retry (deterministic); `failed` at once |
| `401` | Missing or wrong token | No retry; `failed` at once (configuration error) |
| `503` | `rules_loaded` is false (starting or rules lost) | Retry |
| `500` | `ipset` returned an error | Retry |
| transport error / timeout | Receiver unreachable | Retry |

Rules:
- The receiver binds to its `mgmt_net` address only; `FORWARD` policy DROP keeps it unreachable
  from `attacker_net` (observed in ADR-019).
- The receiver parses the IP with `ipaddress` and builds the command as an argument list (no
  shell). The token is compared in constant time and never logged.
- **TTL validation:** `ttl_seconds` must be an integer in `1..ttl.max_seconds` (`policy.yaml`).
  A missing, zero, negative or non-integer value is rejected with `400`, never defaulted: in
  `ipset`, `timeout 0` means a permanent entry, which FR-11 forbids.
- **`/health` is unauthenticated.** It exposes only `boot_id` and a boolean, it is reachable
  only from `mgmt_net`, and the container healthcheck can then call it without holding the
  token. `boot_id` changes on every gateway start.
- **`rules_loaded` is computed on every call** (the set exists and the DROP rule is present), not
  set once at startup, so it turns false if the rules are lost while the container runs. The
  gateway healthcheck uses `/health` (ADR-019 startup race); `503` keeps dependent services
  waiting.
- The agent (`IpsetFirewallAdapter`) retries `5xx`, `503` and transport errors three times (1, 2,
  4 s) before `BLOCK_FAILED` (Section 14); `4xx` is not retried, because it would only turn the
  retries into a false `BLOCK_FAILED` after 7 s. It polls `/health` every
  `GATEWAY_CHECK_INTERVAL_S` and re-applies active blocks when `boot_id` changes.
- **Re-applied blocks carry the remaining TTL** (`expires_at − now`, ADR-005), not the original
  one; `-exist` makes the `add` an overwrite of the timeout, which is the intended behaviour.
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
  - One more process in the gateway container (Role 2). **The receiver is the container's
    foreground process**, so if it crashes the whole container exits and Docker restarts it; a
    background receiver could die while the container stays up, and Docker does not restart a
    container that is only `unhealthy`. The restart empties the set, which the `boot_id`
    reconciliation already covers, so this is the safer failure mode.
- Affected quality attributes: security (+), availability during change (+), simplicity (−,
  small protocol to maintain).
- Role 2 agreement: the gateway side (Role 2, receiver owner) reviewed this ADR on #96 and agreed
  to mechanism (b); its requested changes (TTL validation, `400`/`503`, `/health` and
  `rules_loaded`, receiver supervision, remaining TTL on re-apply) are recorded above and are
  requirements for the gateway receiver.
- Dissenting view: none recorded.
- Condition for revisiting the decision: the gateway moves to a firewall product with its own API
  (then a new `FirewallAdapter`), or the lab adopts mTLS for all `mgmt_net` traffic.
