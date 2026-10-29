# ADR-007: STIX 2.1-compatible indicator export, custom internal event schema

- **Status:** Accepted (2026-10-26, team lead)
- **Date:** 2026-10-05 (proposed), 2026-10-26 (accepted)
- **Decision owner:** Enrichment, data and security (Role 3)
- **Related requirements:** FR-14, NFR-08, NFR-11; Section 3 (MSSP stakeholder, future work),
  Section 20.4 (transfer)

## Context
Two different formats are in play:

- **Inside the system** sensors, the engine, the action agent and the panel exchange `RawEvent`,
  `NormalizedEvent`, `EnrichmentResult`, `Decision` and `BlockCommand` (Section 10). These are
  optimised for one pipeline: flat, small (~1 KB), validated with Pydantic, versioned by
  `schema_version`, additive-only (Section 18.2).
- **Outside the system** the value of a threat intelligence network is that its conclusions can
  be shared: with another SOC, a SIEM, an MSSP (Section 3) or a firewall vendor feed. The common
  language for that is STIX 2.1 (OASIS), usually transported over TAXII. A course evaluator will
  also ask whether the output is interoperable.

The question is which format each side uses, and where translation happens.

## Considered Alternatives
1. **Full STIX everywhere** — events become `observed-data`, indicators `indicator`, decisions
   `sighting`/`course-of-action`; one format end to end. Con: STIX objects are verbose (IDs,
   `spec_version`, timestamps, references) and graph-shaped; the Cowrie parser and every
   consumer would have to build and walk object graphs; a STIX library becomes a dependency of
   every sensor; the score breakdown, sensor zone and `source_confidence` have no STIX home and
   would end up in custom properties anyway; contract tests get much harder.
2. **Fully custom format, inside and out** — no extra work. Con: every consumer outside the
   system needs a bespoke integration; the project cannot claim interoperability; MSSP future
   work starts with a format migration.
3. **Custom internal schema, STIX 2.1 at the boundary** (this decision) — the pipeline keeps the
   Section 10 contracts; a one-way exporter maps the *conclusions* (indicators and their
   decisions) to STIX when they leave the system.

## Decision
Alternative 3: the internal contracts stay as they are (Section 10), and indicators are exported
as a STIX 2.1 bundle by a read-only exporter. Translation happens once, at the edge, the same way
sensor formats are translated once at the other edge (ADR-013).

Mapping (only what the system concludes, never raw events):

| STIX object | Source | Notes |
|---|---|---|
| `identity` | static | The producing organisation (`identity_class: organization`) |
| `indicator` | `indicators` + latest `decisions` row | `pattern: [ipv4-addr:value = '<ip>']` (or `ipv6-addr`), `pattern_type: stix`, `indicator_types: ["malicious-activity"]`, `valid_from = first_seen`, `valid_until = expires_at` of the active block, `confidence = score` (0–100 fits STIX directly) |
| `sighting` | `events` aggregated per indicator | `count`, `first_seen`, `last_seen`; `where_sighted_refs` → the `identity` (sensor names are not exported) |
| `marking-definition` | static | TLP:AMBER by default |
| custom property `x_threatnet_breakdown` | `decisions.breakdown` | Keeps explainability for STIX consumers that understand it; ignored by others |

Rules for the exporter:
- Only `BLOCKED`, `EXPIRED` and `PENDING_APPROVAL` indicators with a public IP are exported.
  Private lab IPs, whitelisted IPs and internal-zone `ALERT`s are never exported (Section 20.4).
- Usernames, password HMACs, commands and sensor IDs are never exported (Section 20.1).
- Deterministic STIX IDs (`indicator--<uuid5(namespace, ip)>`) so that a re-export updates
  instead of duplicating objects.
- The exporter is read-only (`panel_rw` SELECT), so it cannot affect decisions.

**The exporter is not built in this version; it is recorded in `docs/backlog.md`.** This ADR
records the format decision only (team lead scope decision on #94): if the exporter is built
later (week 10 scope decision at the earliest), it follows the mapping and rules above and is
delivered as `GET /api/export/stix` (`admin` role). A TAXII server is out of scope either way.

## Consequences
- Positive: the pipeline keeps small, testable contracts; interoperability can be added later as
  one isolated module without touching the pipeline; the score maps naturally to STIX
  `confidence`.
- Negative / accepted trade-off:
  - Once the exporter is built, two models of an indicator exist; the mapping must be kept in sync
    when Section 10 grows (a contract test would validate exported bundles against the STIX 2.1
    JSON schema).
  - Export is one-way: STIX feeds from others are **not** imported (importing would be a new
    `ThreatIntelAdapter`, not part of this decision).
  - In this version the system cannot share its conclusions in a standard format; interoperability
    is a documented design, not a working feature. Accepted to keep the schedule (PROJECT_PLAN
    out-of-scope rule); the export endpoint is therefore not added to Section 16 or the FR list.
- Affected quality attributes: interoperability (+), modifiability (+), simplicity of the core
  (+), privacy (risk controlled by the export rules above).
- Dissenting view: _to be recorded in the decision meeting._
- Condition for revisiting the decision: the MSSP scenario (Section 3) becomes in scope, which
  would need TAXII and possibly STIX import.
