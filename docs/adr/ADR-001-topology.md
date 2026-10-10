# ADR-001: Distributed sensors + centralized analysis topology

- **Status:** Proposed
- **Date:** 2026-09-22
- **Decision owner:** Team lead (Role 1)
- **Related requirements:** FR-01, FR-08, NFR-02, NFR-04

## Context
Sensors must be deployed across different network zones, yet an IP's score must be computed
by looking at events from all sensors together (spread component, Section 13.3).

## Considered Alternatives
1. **Fully P2P network** — resilient, no single point of failure; but producing a consistent
   score and reconciling conflicting decisions is complex — high risk for the course timeline.
2. **Local analysis on every node** — simple and fast; but the spread component cannot be
   computed and cross-sensor correlation is lost.
3. **Distributed sensors + centralized analysis** — correlation is possible, development is
   simple; the center becomes a single point of failure.

## Decision
Option 3: sensors are distributed, analysis is centralized.

## Consequences
- Positive: Cross-sensor correlation, consistent and explainable scores, simple development.
- Accepted trade-off: The center is a single point of failure. The risk is mitigated in two
  ways: a durable queue (no event loss while the engine is down, NFR-02) and two instances of a
  stateless engine (ADR-012).
- Affected quality attributes: Correctness (+), availability (−, mitigated), simplicity (+).
- Condition for revisiting: Sensors spread across dozens of organizations (MSSP scenario).
