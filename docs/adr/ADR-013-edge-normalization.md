# ADR-013: Normalization at the edge (in the sensor agent)

- **Status:** Accepted (2026-10-24, team lead)
- **Date:** 2026-10-10 (proposed), 2026-10-24 (accepted)
- **Decision owner:** Honeypots, parsers, auth_log and security tests (Role 5)
- **Related requirements:** FR-01, FR-05, FR-19, NFR-04, NFR-06, NFR-11
- **Spec sections:** 7.2, 10.1, 12, 13.1, 18.2, 20.2, 25, 33

## Context
Every sensor writes its own log format: Cowrie writes `cowrie.json`, the HTTP honeypot writes
its own access log, and the optional `auth_log` sensor reads OpenSSH `auth.log` lines
(Section 25). The engine understands one format, `RawEvent` (Section 10.1). Something has to
convert one into the other, and the question is **where**. The pressures are:

- **Availability during change (NFR-06).** A new sensor or sensor type is added while the
  system is under attack, with zero event loss and no processing interruption (Section 18.1).
- **Extensibility (NFR-04, FR-19).** The `auth_log` sensor is the planned proof that a new
  sensor type needs "no pipeline code changes; only a new parser + configuration" (Section 25).
- **Privacy (NFR-11, Rule 15).** Captured passwords must never be stored in plaintext anywhere.
  Cowrie's log contains the real password, so it must be masked before it leaves the sensor
  (Section 20.2).
- **Stateless, replicated engine (ADR-012).** Two engine instances compete for one queue;
  anything the engine does for every event is paid for in both.
- **Team boundary (Section 33).** Role 5 owns the parsers; Role 2 owns publishing. The boundary
  between them is the `RawEvent` a parser produces.

"Normalization" is used for two different jobs in the spec, and this ADR separates them:

| Job | Examples | Where |
|---|---|---|
| **Format conversion** | Cowrie `eventid` → `event_type`, log line → `RawEvent`, password → `password_masked` / `password_hmac` / `password_length` | Sensor agent (this decision) |
| **Pipeline normalization** | Schema validation, canonical IP and `ip_class`, UTC time, deduplication by `event_id`, whitelist check, `sensor_zone` / `sensor_status` from the registry, `source_confidence` (Section 13.1) | Engine `Normalizer` filter (unchanged) |

The engine never trusts what is inside an event for zone or status (Rule 14), so moving format
conversion to the edge does not move any trust decision to the edge.

## Considered Alternatives
1. **Central normalization** — sensors forward their raw log lines (or raw JSON) and the engine
   has one parser per `sensor_type`.
   - Pros: sensor agents stay thin and are almost identical; a parser bug is fixed once, in the
     engine, and the raw record is available centrally for re-processing.
   - Cons: every new sensor type needs engine code and a rolling update (Section 18.3), which
     breaks the "no pipeline code changes" claim for `auth_log` and ties sensor delivery to the
     engine release; raw lines contain plaintext passwords, so masking would still have to
     happen in the agent, which means the agent already needs format knowledge; the engine's
     per-event CPU cost grows with the number of formats; engine code has to know every
     sensor's quirks.
2. **Normalization at the edge** (this decision) — each sensor agent runs a parser for its own
   source and publishes only `RawEvent`s.
   - Pros: the engine knows one format; a new sensor type ships as a parser with the sensor and
     the engine is untouched (Section 18.1); passwords are masked at the first point where the
     raw line exists; parsing cost is spread over the sensors.
   - Cons: parser logic is deployed in many places; a parser bug has to be fixed on every
     affected sensor; the original log line is not available in the core.
3. **Hybrid: parse at the edge and also ship the raw line** (for example in `details.raw`) so
   the core can re-parse later.
   - Pros: allows re-normalization after a parser fix.
   - Cons: ships the raw line with the plaintext password, which violates NFR-11 and Rule 15, or
     requires a second masking pass in the agent over free text; doubles message size (capacity,
     Section 23, NFR-12); the engine would depend on two representations.

## Decision
Alternative 2. Each sensor agent converts its own source format into `RawEvent` with a parser
under `sensors/sensor-agent/parsers/` (`cowrie_parser.py`, `http_parser.py`,
`authlog_parser.py`), and masks passwords there (`masking.py`). The engine accepts only
`RawEvent` and keeps every pipeline-normalization step of Section 13.1. The reason is that it is
the only option that lets a new sensor type be added without touching or restarting the engine
and that keeps plaintext passwords inside the sensor.

Rules that follow from this decision:

- A new sensor type means a new `Parser` subclass (`parse(line) -> RawEvent | None`) delivered
  with the sensor; engine code does not change (Section 18.1).
- A parser returns `None` for lines that carry no event; it does not invent fields. Event types
  that the engine does not know are still accepted (tolerant reader, Section 18.2).
- A parser never puts the sensor zone or status in the event. The registry decides (Rule 14).
- Every parser has a golden-file contract test in `tests/contract/` fed from `tests/fixtures/`,
  and no fixture contains a real password (Rule 15).
- The agent reports `agent_version` and `supported_schema_versions` in the heartbeat
  (Section 10.6), so a version mismatch between a parser and the engine is visible to the
  registry.

## Consequences
- Positive: the engine stays independent of sensor diversity (anti-corruption layer, Section
  18.2); adding a sensor type is a sensor-side change with no engine rollout; the `auth_log`
  extensibility scenario (Section 25) is possible as written; the raw password exists only
  inside the agent process; parsing cost is spread over the sensors instead of concentrated in
  the two engine instances.
- Negative / accepted trade-off:
  - **No raw record in the core.** If a parser has a bug, events already published stay wrong
    and cannot be re-normalized centrally; only the log on the sensor still holds the original.
  - **Parser logic is distributed.** A parser fix has to be redeployed with each affected
    sensor, and for a while sensors can run different parser versions.
  - **Parser quality is now a sensor-side responsibility.** Contract and golden-file tests
    carry the quality bar, since the engine cannot correct a wrong mapping.
  - Sensor agents are heavier than a pure log forwarder.
- Affected quality attributes: modifiability (+), availability during change (+), privacy (+),
  extensibility (+), consistency across sensors (−), operability of parser fixes (−).
- Dissenting view: _to be recorded in the decision meeting._
- Condition for revisiting the decision: a requirement to keep or replay raw sensor records
  centrally appears, parser version drift between sensors becomes hard to manage, or a source
  that cannot run a Python agent has to be supported.
