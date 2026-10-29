# ADR-015: Panel frontend technology

- **Status:** Proposed
- **Date:** 2026-10-29
- **Decision owner:** <Role 4 — adını yaz>

## Context

Section 6 leaves the panel frontend open ("React + Vite or plain HTML + HTMX, decided via ADR") and Section 36 lists it as an open decision. The panel backend is already fixed as FastAPI (REST + WebSocket), and the whole system runs on one machine under Docker Compose.

What the panel has to do (Section 16):

- Seven screens: live stream, approval queue, active blocks, indicator detail, system health, sensors, alerts. Most are tables, forms and approve/reject/remove buttons.
- One live channel: `WS /ws/live`, fed from the `decisions` and `alerts` exchanges.
- Session-based login, CSRF protection, two roles (`analyst`, `admin`). The panel is a threat target (T-06), so every extra dependency and client-side trust decision matters.
- The panel only displays the score `breakdown` it receives; it does not recompute it (ADR-018).
- NFR-13: an analyst reaches the rationale of a decision in at most 2 clicks.

Constraints that bear on the choice:

- Every other service is Python 3.12; CI today is `ruff`, `black`, `mypy`, `pytest` (Sections 6, 29, 30.4).
- Time-dependent charts and dashboards are already covered by Grafana, which is mandatory (#12, Section 22.4), so the panel does not need rich charting.
- Role 4 owns the panel, the demo, the load test and `attack-sim`, and the project has a fixed timeline (demo in about 12 minutes, Section 31).
- <Ekibin React/HTMX deneyimi: toplantıda netleştirilecek ve buraya yazılacak.>

## Considered Alternatives

1. **React + Vite (SPA)**
   - Pros: component model and rich client-side state (filtering or pausing the live stream, optimistic updates); large ecosystem and community knowledge; consumes the JSON REST API in Section 16 as it is; strong portfolio value.
   - Cons: adds a Node toolchain (npm, Vite, a frontend test runner) next to an otherwise Python-only stack; CI and Docker build get a second pipeline; larger dependency surface for a component that is itself a threat target (T-06); the SPA needs its own session, CSRF and error handling on the client; UI tests are a separate effort from the pytest suite (Section 29).

2. **HTMX + server-rendered HTML (FastAPI + Jinja2 templates)**
   - Pros: stays Python-only, so `ruff`/`mypy`/`pytest` and `httpx` cover the panel, and there is no new build step or CI job; session cookie and CSRF token are handled server-side in one place; one vendored static JS file instead of a `node_modules` tree; the WebSocket extension and out-of-band swaps are enough for the live stream and score colouring; small enough to finish and polish within the schedule.
   - Cons: the panel needs HTML fragment routes in addition to the JSON API in Section 16 (the JSON API stays for scripts and tests, so there are two representations); complex client-side state is awkward; fewer ready-made UI components; less transferable experience for the team.

## Decision

<Toplantıdan sonra doldurulacak. Taslak öneri: HTMX + server-rendered HTML.>

Draft rationale: the panel is mostly tables, forms and one live stream, so the main cost of React (second toolchain, larger attack surface, separate client-side session and CSRF handling) buys little here, while HTMX keeps the stack, tests and security controls in Python.

## Consequences

- Positive: <kararı verince doldur — örn. tek dil, tek CI hattı, küçük bağımlılık yüzeyi>
- Negative / accepted trade-off: <örn. HTMX seçilirse: HTML fragment route'ları JSON API ile birlikte bakım yükü; karmaşık istemci durumu zor>
- Affected quality attributes: security (T-06 dependency surface), testability (NFR-14), usability (NFR-13), delivery speed
- Dissenting view (recorded from the decision meeting): <toplantıda karşı görüş savunan kişi ve gerekçesi buraya yazılacak>
- Condition for revisiting the decision: <örn. istemci tarafında canlı filtreleme/etkileşim ihtiyacı HTMX ile karşılanamayacak hale gelirse>
