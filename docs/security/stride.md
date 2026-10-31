# STRIDE threat model — scenarios and test mapping

Detail for PROJECT_SPEC Section 19. The summary table there stays the reference for threat IDs,
mitigations and residual risk; this file adds, for each threat, a concrete attack scenario, the
code or configuration that mitigates it, and **how we prove it**: a test, a quality scenario or an
explicitly accepted risk. A threat without one of those three is a gap.

Status column: **planned** = test not in `main` yet (issue, and the open PR if there is one, in
brackets); **exists** = in `main`; **accepted** = residual risk accepted and reported. A row
flips from planned to exists when its PR is merged.

## Trust boundaries

| Boundary | Between | Crossed by |
|---|---|---|
| B1 | `attacker_net` ↔ `dmz_net` (gateway) | attacker traffic to honeypots |
| B2 | honeypot ↔ sensor agent | log lines (`cowrie.json`, HTTP honeypot log) |
| B3 | sensor agent ↔ RabbitMQ (`mgmt_net`) | `RawEvent`, `Heartbeat` |
| B4 | engine ↔ external intelligence (internet) | public IP only (Section 20.4) |
| B5 | analyst browser ↔ panel | REST, WebSocket |
| B6 | action agent ↔ gateway | block / unblock commands |
| B7 | services ↔ PostgreSQL / Redis | SQL, cache keys |

## Summary mapping

| ID | Threat | STRIDE | Boundary | Verified by | Status |
|---|---|---|---|---|---|
| T-01 | Fake sensor injects events | S, T | B3 | `tests/security/test_rogue_sensor.py` (QS-09) | planned (#73) |
| T-02 | Compromised real sensor targets a legitimate IP | T | B2, B3 | `tests/unit/test_policy.py::test_one_first_time_sensor_needs_a_human`; accepted risk R-01 | planned (#60, PR #108); **accepted** |
| T-03 | Block via spoofed source IP | S | B1 | `tests/unit/test_policy.py::test_spoofable_connection_only_traffic_never_blocks`; `tests/security/test_spoof_and_reputation.py::test_syn_only_never_blocks` (QS-10a) | planned (unit: #60, PR #108; security: #73) |
| T-04 | Reputation poisoning | T | B4 | `tests/unit/test_policy.py::test_reputation_alone_never_blocks`; `tests/security/test_spoof_and_reputation.py::test_reputation_alone_never_blocks` (QS-10b); `tests/unit/test_threat_intel_providers.py` (response validation) | planned (unit: #60, PR #108; security: #73; validation: #57, draft PR #88) |
| T-05 | Eavesdropping / injection on the broker | I, T | B3 | `tests/security/test_broker_permissions.py` (TLS + per-user permissions, against compose) | planned (#73) |
| T-06 | Panel compromise | E, T | B5 | `tests/e2e/test_panel_auth.py` (roles, CSRF, login limit); static whitelist immutability test | planned (#65) |
| T-07 | Audit log modified or deleted | R | B7 | `tests/unit/test_audit_hash_chain.py` (tamper detection); `tests/integration/test_audit_chain.py` (INSERT-only roles, trigger) | planned (#54/#55, draft PR #87) |
| T-08 | Event flood | D | B3 | QS-12 (`attack-sim/load_gen.py`); queue `x-max-length` test | planned (#74) |
| T-09 | Honeypot used as jump point | E | B1, B2 | `gateway/lab/TEST_LOG.md` (honeypot cannot initiate through gateway); compose egress check | partially exists (ADR-019 lab) |
| T-10 | Secret leakage | I | repo, logs | gitleaks in CI; `tests/unit/test_threat_intel_providers.py::test_api_key_not_logged_or_returned` | gitleaks: exists (CI); test: planned (#57, draft PR #88) |
| T-11 | System blocks its own infrastructure | D | B6 | `tests/unit/test_action_agent.py::test_whitelisted_ip_skipped` (QS-03) | planned (#64, draft PR #89) |
| T-12 | Impersonating another sensor | S | B3 | `tests/security/test_rogue_sensor.py::test_user_id_mismatch_rejected` | planned (#73) |

Additional privacy check (Section 20, not a STRIDE row): NFR-11 plaintext password search —
`tests/unit/test_masking.py` (exists) and `tests/security/test_no_plaintext_password.py` (QS-11,
planned #73). FR-06 private IPs never leave — `tests/unit/test_private_ip_never_external.py`
(planned, #56, draft PR #88).

## Threat details

### T-01 Fake sensor injects events (Spoofing, Tampering)
- **Scenario:** An attacker who reaches `mgmt_net` (or a misconfigured container) connects to
  RabbitMQ and publishes `login_success`/`command` events for 8.8.8.8 to get it blocked.
- **Preconditions:** network reachability to the broker; valid credentials or a guest account.
- **Mitigations:** per-sensor RabbitMQ users created by `tools/sensor_admin.py`, write-only
  permission limited to `event.<own type>.*` and `sensor.heartbeat.<own id>` (Section 12.2);
  `guest` disabled; TLS; a sensor seen for the first time is `QUARANTINED` → `source_confidence = 0`
  → decision at most `MONITOR` (Section 13.4 rule 2).
- **Verification:** QS-09 — (a) connection without credentials is refused; (b) a newly registered
  sensor publishes 500 high-score events; 0 `AUTO_BLOCK`, all decisions `MONITOR`.
- **Residual risk:** Low.

### T-02 Compromised real sensor gets a legitimate IP blocked (Tampering)
- **Scenario:** An approved honeypot container is taken over; the attacker writes fake
  `file_download` events for a partner's IP.
- **Mitigations:** `spread` is 0 when only one sensor sees the IP, so behaviour 100 + reputation
  0 gives `0.40×100 = 40` → `MONITOR`; with reputation 100 it reaches 75 → `PENDING_APPROVAL`, i.e.
  a human decides. Static whitelist for known partners; TTL (ADR-005) limits damage; per-sensor
  event-rate alert.
- **Verification:** decision policy unit test — events from one first-time sensor never reach
  `AUTO_BLOCK`; a human has to approve (`test_policy.py::test_one_first_time_sensor_needs_a_human`);
  ATAM risk R-01.
- **Residual risk:** **Medium, accepted** — a compromised sensor plus a high public reputation can
  push an IP into the approval queue.

### T-03 Block via IP spoofing (Spoofing)
- **Scenario:** The attacker sends SYN packets with the source address of the organisation's
  mail provider to make the system block it.
- **Mitigations:** score-raising events need a completed TCP session (login, command, download,
  HTTP request); `connection`/`http_probe` give at most 10 behaviour points; IPs with only these
  event types are not enriched externally (ADR-006 tier 0), so reputation cannot add to them either.
- **Verification:** QS-10a — 1000 `connection` events from one IP across three sensors stay below
  `auto_block_threshold`. Even with `spread = 100` the score is at most
  `0.615×10 + 0.385×100 ≈ 45` (reputation excluded, worst case) → `MONITOR`; the test pins this.
- **Residual risk:** Low.

### T-04 Reputation poisoning (Tampering)
- **Scenario:** An adversary mass-reports a legitimate IP on AbuseIPDB, then sends one connection
  from it (or waits until it appears in our traffic).
- **Mitigations:** reputation weight 0.35 → at most 35 points without behaviour; HTTPS to
  providers; adapters validate response fields (type, range 0–100) and treat anything else as
  `error` instead of trusting it; tier 0 skips external lookups for connection-only IPs.
- **Verification:** QS-10b — one `connection` from an IP with mock reputation 100 → `MONITOR`;
  provider unit tests feed malformed and out-of-range responses.
- **Residual risk:** Low.

### T-05 Eavesdropping on / injecting into the broker (Information disclosure, Tampering)
- **Scenario:** A process on `mgmt_net` sniffs AMQP traffic to read events or injects decisions.
- **Mitigations:** `amqps` (TLS) for all connections (temporarily plain AMQP in local development
  until weeks 6–7, see `.env.example`); one user per service with least privilege; the attacker
  network cannot reach `mgmt_net` (ADR-019 lab: FORWARD policy DROP).
- **Verification:** broker permission test against the compose stack: a sensor user cannot
  consume, cannot publish to `actions`, cannot publish another sensor's routing key.
- **Residual risk:** Low (Medium until TLS is enabled).

### T-06 Panel compromise (Elevation of privilege, Tampering)
- **Scenario:** Stolen analyst credentials are used to unblock an attacker or block the DNS
  resolver.
- **Mitigations:** session login with argon2 hashes, CSRF tokens, failed-login limit, two roles
  (`analyst`, `admin`), static whitelist not editable from the panel, every write in `audit_log`.
- **Verification:** panel tests — `analyst` cannot call `admin` endpoints; request without CSRF
  token rejected; sixth failed login blocked; `DELETE /api/whitelist` cannot remove a static entry.
- **Residual risk:** Medium (an analyst account can still unblock attackers; it is audited).

### T-07 Audit log deleted or modified (Repudiation)
- **Scenario:** After unblocking an attacker, an insider with the panel's database credentials
  deletes or edits the audit row.
- **Mitigations:** application roles have only `INSERT, SELECT` on `audit_log`; trigger rejects
  `UPDATE/DELETE/TRUNCATE`; hash chain makes superuser edits detectable (ADR-014).
- **Verification:** unit test — edit, delete and reorder a row in an in-memory chain, verifier
  reports the first broken id; integration test — as `panel_rw`, `UPDATE audit_log` fails.
- **Residual risk:** Low (a superuser can rewrite the whole chain; see ADR-014 for the anchor
  mitigation).

### T-08 Event flood (Denial of service)
- **Scenario:** A botnet runs Hydra against all honeypots at 2000 events/s.
- **Mitigations:** per-sensor rate limit in the agent; `raw-events` `x-max-length` with
  `reject-publish` → agent switches to its local buffer (ADR-016); `prefetch_count = 20`; queue
  depth alert at 5000; tiered enrichment keeps external calls per IP, not per event.
- **Verification:** QS-12 (1000 events/s for 60 s, zero loss).
- **Residual risk:** Medium (if the agent buffer fills up, the lowest-scoring events are dropped
  first, `connection` and `http_probe`, then the oldest of any type; every drop is counted and
  alerted, Section 21).

### T-09 Honeypot used as a jump point (Elevation of privilege)
- **Scenario:** Cowrie is escaped; the attacker uses the container to reach `mgmt_net` or the
  internet.
- **Mitigations:** honeypot and agent in separate containers; only the agent is on `mgmt_net`;
  gateway `FORWARD` policy DROP blocks honeypot-initiated traffic; no capabilities on honeypots.
- **Verification:** ADR-019 lab check "honeypot stand-in cannot initiate connections through the
  gateway"; to be repeated against the real compose file.
- **Residual risk:** Low.

### T-10 Leakage of API keys and secrets (Information disclosure)
- **Scenario:** A developer commits `.env`, or an exception log prints the AbuseIPDB request
  headers.
- **Mitigations:** keys only in environment variables; `.env` in `.gitignore`; gitleaks in CI;
  adapters never log headers, and errors are logged with status code and provider name only.
- **Verification:** gitleaks job; provider unit test asserts the API key does not appear in any
  log record or `ProviderResult`.
- **Residual risk:** Low.

### T-11 The system blocks its own infrastructure (Denial of service)
- **Scenario:** A bug in the decision step, or a poisoned reputation, produces `AUTO_BLOCK` for
  the gateway or the vulnerability scanner.
- **Mitigations:** static whitelist (`policy.yaml > whitelist_static`) checked by the engine
  (Section 13.4 rule 1) **and again** by the action agent before every `BLOCK` (Section 14);
  the agent records `skipped_whitelisted` and raises an alert (an engine bug).
- **Verification:** action-agent unit test — a `BlockCommand` for a whitelisted IP never reaches
  the firewall adapter; QS-03.
- **Residual risk:** Low.

### T-12 Impersonating another sensor (Spoofing)
- **Scenario:** A legitimate but compromised `http-01` publishes events claiming to be the
  internal sensor `ssh-int-01` to trigger internal `ALERT`s, or claims `zone: dmz`.
- **Mitigations:** RabbitMQ verifies the AMQP `user_id` against the connection user; the engine
  compares `user_id` with `sensor_id` and rejects mismatches with a security alert; zone and
  status always come from the registry (Rule 14).
- **Verification:** security test publishes with `user_id = http-01`, `sensor_id = ssh-int-01` →
  rejected, alert raised, no decision.
- **Residual risk:** Low.

## Maintenance

When a threat, mitigation or test changes: update this file and Section 19 in the same PR, and
the traceability matrix (Section 28) if a requirement's verification changes.
