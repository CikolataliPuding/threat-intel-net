# ADR-015: Panel frontend technology

- **Status:** Accepted
- **Date:** 2026-10-31
- **Decision owner:** ethemm8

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
- Timeline: the panel work (#65, #66, #67) is in M6, week 10, followed by test and demo in week 11, so the panel has about one week.
- The panel displays attacker-controlled text: usernames, `command` input, HTTP paths and URLs captured by the honeypots. This is an XSS surface whichever option is chosen and must be handled explicitly (T-06).
- Team experience: the team has strong HTMX experience, so the chosen option is also the one the team can deliver fastest and with the least risk.

## Considered Alternatives

1. **React + Vite (SPA)**
   - Pros: component model and rich client-side state (filtering or pausing the live stream, optimistic updates); large ecosystem and community knowledge; consumes the JSON REST API in Section 16 as it is; strong portfolio value.
   - Cons: adds a Node toolchain (npm, Vite, a frontend test runner) next to an otherwise Python-only stack; CI and Docker build get a second pipeline; larger dependency surface for a component that is itself a threat target (T-06); the SPA needs its own session, CSRF and error handling on the client; UI tests are a separate effort from the pytest suite (Section 29).

2. **HTMX + server-rendered HTML (FastAPI + Jinja2 templates)**
   - Pros: stays Python-only, so `ruff`/`mypy`/`pytest` and `httpx` cover the panel, and there is no new build step or CI job; session cookie and CSRF token are handled server-side in one place; two small vendored static JS files (`htmx` and its WebSocket extension `htmx-ext-ws`) instead of a `node_modules` tree; the extension and out-of-band swaps are enough for the live stream and score colouring; small enough to finish and polish within the schedule.
   - Cons: the panel needs HTML fragment routes in addition to the JSON API in Section 16 (the JSON API stays for scripts and tests, so there are two representations); complex client-side state is awkward; fewer ready-made UI components; less transferable experience for the team.

## Decision

We use **HTMX with server-rendered HTML** (FastAPI + Jinja2 templates, `htmx` and `htmx-ext-ws` vendored as static files) for the panel frontend.

Rationale: the panel is mostly tables, forms and one live stream, so the main cost of React (second toolchain, larger attack surface, separate client-side session and CSRF handling) buys little here, while HTMX keeps the stack, tests and security controls in Python.

## Consequences

- Positive: the panel stays Python-only, so `ruff`, `mypy` and `pytest` cover it with no second toolchain, CI job or Docker build; session and CSRF handling stay server-side in one place; the dependency surface is two small vendored files; it fits the one week the schedule gives the panel (M6, week 10).
- Negative / accepted trade-off: the panel needs HTML fragment routes next to the JSON API in Section 16, so two representations must be kept in step; complex client-side state (for example filtering or pausing the live stream) is harder than in React; fewer ready-made UI components.
- Handling of untrusted content (T-06), whichever option is chosen:
  - React: output is escaped by default; `dangerouslySetInnerHTML` is not used.
  - HTMX: Jinja2 autoescape stays on, and containers that render untrusted content (usernames, `command` input, HTTP paths and URLs) get `hx-disable`, so injected `hx-*` attributes are never processed.
- Affected quality attributes: security (T-06 dependency surface), testability (NFR-14), usability (NFR-13), delivery speed
- Dissenting view: none. Nobody objected to HTMX during the discussion.
- Condition for revisiting the decision: if a screen needs client-side interaction that HTMX cannot reasonably provide, or if the HTML fragment routes and the JSON API start to drift apart.
