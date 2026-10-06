"""One-time bootstrap of the GitHub task board (labels, milestones, Projects v2 board, backlog).

Why this lives in the repo: the initial backlog is derived from PROJECT_SPEC (Sections 26-36)
and PROJECT_PLAN (B.7). Keeping the generator here documents where every card came from and lets
the board be rebuilt if it is ever lost. The script is idempotent: re-running it skips labels,
milestones and issues that already exist and only re-applies project fields (Role, Priority, Size,
Spec ref, Start, Target). Status is set only on newly created cards, so a re-run keeps progress.

Changing roles: edit ROLES / the card's role here, .github/roles.yml and PROJECT_SPEC Section 33.
A new select option (e.g. a new role) must be added once in the board UI (Settings > Fields), because
replacing a field's options through the API can clear the values already set on cards.

Requirements: GitHub CLI (`gh`) logged in with the `project` scope (the script only borrows its
token locally; all API calls go over one kept-alive HTTPS connection, which matters on flaky
networks where every new connection may time out):
    gh auth login
    gh auth refresh -s project

Usage (from the repository root):
    python tools/seed_github_project.py --dry-run     # print what would happen
    python tools/seed_github_project.py               # do it
"""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import ssl
import subprocess
import sys
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

REPO = "CikolataliPuding/threat-intel-net"
OWNER = "@me"
PROJECT_TITLE = "Threat Intel Net - 12 Weeks"
WEEK1_MONDAY = dt.date(2026, 9, 28)
PAUSE_S = 0.3  # stay well below GitHub's secondary rate limits for content creation
RETRY_WAITS_S = (3, 5, 10, 20, 30, 60)
TIMEOUT_S = 30

ROLES = {
    1: "Role 1 · Architect/Lead",
    2: "Role 2 · Infra & Sensors",
    3: "Role 3 · Enrichment/Data/Security",
    4: "Role 4 · Panel/Test/Demo",
    # Five-person team (PROJECT_SPEC Section 33, 2026-10-05): took the honeypots from role 2 and
    # the security tests from role 3. Must match .github/roles.yml and the feature issue form.
    5: "Role 5 · Honeypots/auth_log/Security tests",
}

STATUS_OPTIONS = [
    ("Backlog", "GRAY", "Not planned for the current week yet"),
    ("Ready", "BLUE", "Planned; can be started"),
    ("In progress", "YELLOW", "Someone is working on it"),
    ("In review", "PURPLE", "PR open, waiting for review"),
    ("Blocked", "RED", "Waiting on a decision, another card or red CI"),
    ("Done", "GREEN", "Merged and meets the Definition of Done (Section 30.2)"),
]

LABELS = {
    "area:shared": ("5319e7", "shared/ contracts (CODEOWNERS: lead approval)"),
    "area:engine": ("1d76db", "Analysis engine"),
    "area:sensors": ("0e8a16", "Honeypots and sensor-agent"),
    "area:enrichment": ("fbca04", "Threat-intel adapters, cache, rate limiter, circuit breaker"),
    "area:data": ("c5def5", "PostgreSQL schema, audit log, retention"),
    "area:action-agent": ("b60205", "Action agent and gateway"),
    "area:panel": ("0052cc", "Panel backend/frontend"),
    "area:infra": ("006b75", "Docker, networks, RabbitMQ, CI"),
    "area:test": ("bfd4f2", "Tests, attack-sim, quality measurements"),
    "area:docs": ("d4c5f9", "Documents, reports, process"),
    "type:feature": ("a2eeef", "Implementation work"),
    "type:adr": ("7057ff", "Architecture decision record (Section 35)"),
    "type:decision": ("f9d0c4", "Open decision (Section 36)"),
    "type:uml": ("c2e0c6", "Diagram (Section 24, docs/uml/)"),
    "type:docs": ("e4e669", "Documentation"),
    "type:test": ("bfdadc", "Test or measurement"),
    "type:process": ("ededed", "Meetings, gates, releases"),
    "type:bug": ("d73a4a", "Something is broken"),
}


@dataclass(frozen=True)
class Milestone:
    key: str
    title: str
    last_week: int
    description: str


MILESTONES = [
    Milestone("M1", "M1 · W1-2 Analysis & requirements", 2, "Plan B.7: requirements, skeleton"),
    Milestone("M2", "M2 · W3-4 Architecture design", 4, "C4, component/deployment, core ADRs"),
    Milestone("M3", "M3 · W5 Detailed design", 5, "Class/sequence/state diagrams, rest of ADRs"),
    Milestone(
        "M4",
        "M4 · W6-7 Infra & sensors - first E2E flow",
        7,
        "Gate: end-to-end flow works, else scope cut #1 (Plan B.7)",
    ),
    Milestone("M5", "M5 · W8-9 Analysis pipeline", 9, "Normalize, enrich, score, decide, persist"),
    Milestone(
        "M6",
        "M6 · W10 Action, panel, optionals",
        10,
        "Gate: scope cut #2 (auth_log, metrics, replay, 2nd engine)",
    ),
    Milestone("M7", "M7 · W11 Test & evaluation", 11, "Quality scenarios, security tests, ATAM"),
    Milestone("M8", "M8 · W12 Report & presentation", 12, "Final report, demo rehearsals"),
]


@dataclass
class Card:
    title: str
    role: int
    labels: list[str]
    milestone: str
    weeks: tuple[int, int]
    priority: str  # Must | Should | Could
    size: str  # S | M | L
    spec: str
    scope: str
    acceptance: list[str] = field(default_factory=list)


def _adr(
    num: int, title: str, alternatives: str, role: int, milestone: str, week: int, extra: str = ""
) -> Card:
    return Card(
        title=f"ADR-{num:03d}: {title}",
        role=role,
        labels=["type:adr", "area:docs"],
        milestone=milestone,
        weeks=(week, week),
        priority="Must",
        size="S",
        spec="§35.1",
        scope=(
            f"Write `docs/adr/ADR-{num:03d}-<short-title>.md` using the Section 35 template.\n\n"
            f"Alternatives to evaluate (Section 35.1): {alternatives}.{extra}"
        ),
        acceptance=[
            "Context, at least two alternatives, decision and accepted trade-off are written",
            "Discussed in a decision meeting; dissenting view recorded under Consequences",
            "Status set to Accepted and merged via PR (lead approval via CODEOWNERS)",
        ],
    )


def _decision(
    title: str, role: int, milestone: str, week: int, spec: str, scope: str, prio: str = "Must"
) -> Card:
    return Card(
        title=f"Decision: {title}",
        role=role,
        labels=["type:decision", "area:docs"],
        milestone=milestone,
        weeks=(week, week),
        priority=prio,
        size="S",
        spec=spec,
        scope=scope,
        acceptance=[
            "Options and recommendation written in this issue",
            "Decision recorded (ADR if it touches schemas, policy.yaml or architecture)",
            "Section 36 checkbox ticked and spec updated if needed",
        ],
    )


def backlog() -> list[Card]:
    c: list[Card] = []
    # --- M1 · W1-2 -------------------------------------------------------------------------
    c += [
        Card(
            "Kick-off: read spec together, confirm roles, set meeting rhythm",
            1,
            ["type:process", "area:docs"],
            "M1",
            (1, 1),
            "Must",
            "S",
            "§33; Lead guide §2-3",
            "Read PROJECT_PLAN and PROJECT_SPEC out loud, confirm Section 33 roles and backups, "
            "agree on meeting days. Notes go to `docs/meetings/`.",
            ["Roles and backup owners filled in on the board", "Meeting notes merged"],
        ),
        Card(
            "Confirm scope and deliverables with the instructor",
            1,
            ["type:process", "area:docs"],
            "M1",
            (1, 1),
            "Must",
            "S",
            "Plan A.2-A.3",
            "15-minute meeting: are scope, out-of-scope list and deliverables right?",
            ["Outcome recorded in `docs/meetings/`", "Spec/plan updated if anything changed"],
        ),
        Card(
            "Every member: `make install && make lint && make test` green locally",
            1,
            ["type:process", "area:infra"],
            "M1",
            (1, 1),
            "Must",
            "S",
            "§30.3",
            "Each member comments on this issue with OS, Python version and a green run.",
            ["All five members confirmed"],
        ),
        Card(
            "Finalize shared schemas and generate JSON Schema for contract tests",
            1,
            ["type:feature", "area:shared"],
            "M1",
            (1, 2),
            "Must",
            "M",
            "§10; FR-05",
            "Align `shared/threatnet_shared/schemas.py` with Section 10 and generate "
            "`shared/threatnet_shared/json_schema/` from Pydantic.",
            [
                "All six models match Section 10 (additive-only rules, Section 18.2)",
                "JSON Schema generated by a make target, contract test validates fixtures",
            ],
        ),
        Card(
            "Use case texts UC-01…UC-11 complete",
            4,
            ["type:docs", "area:docs"],
            "M1",
            (1, 2),
            "Must",
            "M",
            "§5",
            "Write main/alternative flows for the use cases that only have a table row.",
            ["All 11 use cases have pre-condition, main flow, alternatives, post-condition"],
        ),
    ]
    c += [
        _decision(
            "Gateway routing or DOCKER-USER chain",
            2,
            "M1",
            1,
            "§9; §36",
            "Try gateway-container routing in week 1. If it does not work, fall back to the "
            "host `DOCKER-USER` chain and record it in an ADR (Section 9 note).",
        ),
        _decision(
            "Location of mock_reputation.json (Section 13.2 vs 17.1)",
            1,
            "M1",
            2,
            "§13.2; §17.1",
            "Skeleton keeps it under `policy/` and mounts it at `/etc/threatnet/`. Correct "
            "Section 13.2 or move the file.",
        ),
        _decision(
            "decided_at vs created_at for latency measurement",
            1,
            "M1",
            2,
            "§10.4; §22.3",
            "Section 22.3 needs `decided_at`, the Decision schema only has `created_at`. "
            "Treat them as the same, or add a field (schema change → ADR).",
        ),
        _decision(
            "Internal honeypot: Cowrie or another service (e.g. fake SMB)",
            5,
            "M2",
            4,
            "§9.1; §36",
            "Pick the service for `ssh-int-01` and the internal zone.",
            "Should",
        ),
        _decision(
            "Approval timeout and escalate-on-timeout behaviour",
            1,
            "M3",
            5,
            "§13.4; UC-03",
            "Keep 4 h → MONITORING, or change timeout / escalate. Affects policy.yaml.",
        ),
        _decision(
            "Retention periods: keep Section 20.3 or simplify for the course",
            3,
            "M3",
            5,
            "§20.3",
            "Decide which retention rules are implemented in the prototype.",
            "Should",
        ),
        _decision(
            "Prometheus mandatory, or panel health screen only",
            4,
            "M3",
            5,
            "§22",
            "",
            "Should",
        ),
        _decision(
            "Source of the public malicious IP list for replay mode",
            3,
            "M3",
            5,
            "§13.2; FR-18",
            "Pick a public source; IPs are only queried, never contacted.",
            "Should",
        ),
    ]
    # --- ADRs (M2: 001-004, 009-013 · M3: the rest) --------------------------------------------
    c += [
        _adr(
            1,
            "Distributed sensors + centralized analysis",
            "full P2P, local analysis per node",
            1,
            "M2",
            3,
            " A Proposed draft already exists.",
        ),
        _adr(2, "Event-driven asynchronous communication", "synchronous REST", 2, "M2", 3),
        _adr(3, "RabbitMQ as message broker", "Kafka, MQTT", 2, "M2", 3),
        _adr(
            4,
            "Three-tier decision policy",
            "fully automatic, fully manual",
            1,
            "M2",
            4,
            " Also closes the Section 36 item on tuning thresholds 80/50.",
        ),
        _adr(
            9,
            "Sensor self-registration and quarantine",
            "automatic trust, static manual " "registry",
            2,
            "M2",
            4,
        ),
        _adr(
            10,
            "Zone-dependent action (internal → ALERT)",
            "single policy, border block for " "internal detections",
            1,
            "M2",
            4,
        ),
        _adr(
            11,
            "Live policy, rolling code updates",
            "dynamic plugin loading, restart on every " "change",
            1,
            "M2",
            4,
        ),
        _adr(
            12,
            "Stateless engine, two instances, competing consumers",
            "single instance with " "in-memory state",
            2,
            "M2",
            4,
        ),
        _adr(13, "Normalization at the edge (sensor-agent)", "central normalization", 5, "M2", 4),
        _adr(
            5,
            "Time-limited escalating blocks with ipset timeout",
            "permanent blocks, " "application-side timer",
            3,
            "M3",
            5,
        ),
        _adr(
            6,
            "Tiered enrichment, cache, rate limiter, circuit breaker",
            "query every source " "on every event",
            3,
            "M3",
            5,
        ),
        _adr(
            7,
            "STIX 2.1 compatible indicator export",
            "full STIX everywhere, fully custom " "format",
            3,
            "M3",
            5,
        ),
        _adr(8, "Modular monolith engine", "one microservice per pipeline stage", 1, "M3", 5),
        _adr(
            14,
            "Audit log: INSERT-only + hash chain",
            "ordinary table, external WORM storage",
            3,
            "M3",
            5,
        ),
        _adr(
            15,
            "Panel frontend technology",
            "React, HTMX",
            4,
            "M3",
            5,
            " Closes the Section 36 frontend decision.",
        ),
        _adr(
            16,
            "Queue length limit + reject-publish + agent buffer",
            "unbounded queue, " "drop-head",
            2,
            "M3",
            5,
            " Limits are finalized after the week 11 load test.",
        ),
        _adr(
            17,
            "Per-source confidence factor (source_confidence)",
            "equal weight for all " "sensors, separate pipeline for secondary sensors",
            1,
            "M3",
            5,
        ),
        _adr(
            18,
            "ScoreBreakdown total and repeat_offender_bonus fields",
            "compute in panel, " "keep in breakdown JSON only",
            1,
            "M2",
            3,
            " A Proposed draft already exists.",
        ),
    ]
    # --- Diagrams and design docs ----------------------------------------------------------------
    uml = ["type:uml", "area:docs"]
    c += [
        Card(
            "C4 level 1 and 2 diagrams",
            1,
            uml,
            "M2",
            (3, 4),
            "Must",
            "S",
            "§7.1-7.2",
            "Context and container diagrams in `docs/uml/`.",
            ["Rendered and linked in spec"],
        ),
        Card(
            "Component and deployment diagrams",
            2,
            uml,
            "M2",
            (3, 4),
            "Must",
            "M",
            "§7.3; §9",
            "Development and physical views (four networks, containers).",
            ["Rendered in `docs/uml/`"],
        ),
        Card(
            "Class, activity and indicator state diagrams",
            1,
            uml,
            "M3",
            (5, 5),
            "Must",
            "M",
            "§24.1; §24.3",
            "Logical view.",
            ["Match the interfaces in code"],
        ),
        Card(
            "Sensor state diagram",
            2,
            uml,
            "M3",
            (5, 5),
            "Must",
            "S",
            "§24.4",
            "",
            ["Matches Section 12.1 states"],
        ),
        Card(
            "Sequence diagrams: enrichment and auto-block",
            3,
            uml,
            "M3",
            (5, 5),
            "Must",
            "S",
            "§24.2",
            "",
            ["Include cache miss and circuit-open paths"],
        ),
        Card(
            "Use case diagram and sequence: analyst approval",
            4,
            uml,
            "M3",
            (5, 5),
            "Must",
            "S",
            "§5; UC-03",
            "",
            ["Rendered in `docs/uml/`"],
        ),
        Card(
            "STRIDE details in docs/security/stride.md",
            3,
            ["type:docs", "area:docs"],
            "M3",
            (5, 5),
            "Must",
            "M",
            "§19",
            "Scenario and test mapping for T-01…T-12.",
            ["Every threat maps to a test or an accepted risk"],
        ),
        Card(
            "Test plan: quality scenario → test mapping",
            4,
            ["type:docs", "area:test"],
            "M3",
            (5, 5),
            "Must",
            "S",
            "§26; §29",
            "",
            ["Each QS has a script or test file path"],
        ),
        Card(
            "Freeze the scoring model in policy.yaml",
            1,
            ["type:decision", "area:engine"],
            "M3",
            (5, 5),
            "Must",
            "S",
            "§13.3; §17.2",
            "Event scores, weights and thresholds fixed so panel and tests can be written.",
            ["policy.yaml version bumped", "Worked examples of Section 13.3 hold"],
        ),
    ]
    # --- M4 · W6-7 Infra & sensors --------------------------------------------------------------
    c += [
        Card(
            "Docker networks and gateway (ipset/iptables) routing",
            2,
            ["type:feature", "area:infra"],
            "M4",
            (6, 6),
            "Must",
            "L",
            "§9; FR-11",
            "attacker_net, dmz_net, mgmt_net, internal_net and traffic through the gateway.",
            ["Attacker traffic to DMZ passes the gateway", "Manual ipset add blocks it"],
        ),
        Card(
            "Cowrie configuration: believable hostname and banner",
            5,
            ["type:feature", "area:sensors"],
            "M4",
            (6, 6),
            "Must",
            "S",
            "§9.2",
            "",
            ["No default Cowrie settings", "JSON log mounted for the agent"],
        ),
        Card(
            "HTTP honeypot (fake admin endpoints)",
            5,
            ["type:feature", "area:sensors"],
            "M4",
            (6, 6),
            "Must",
            "M",
            "§6; FR-01",
            "`/admin`, `/wp-login.php`, `/.env` etc.",
            [
                "Produces http_probe / http_exploit_attempt events",
                (
                    "`sensors/sensor-agent/parsers/http_parser.py` maps the honeypot log to "
                    "`RawEvent`; golden-file contract test in `tests/contract/`"
                ),
            ],
        ),
        Card(
            "sensor-agent: Cowrie parser and publisher with confirms",
            2,
            ["type:feature", "area:sensors"],
            "M4",
            (6, 7),
            "Must",
            "M",
            "§10.1; §11; FR-01",
            "",
            ["Contract tests with golden files", "Routing key event.<type>.<event>"],
        ),
        Card(
            "sensor-agent: local disk buffer and overflow policy",
            2,
            ["type:feature", "area:sensors"],
            "M4",
            (7, 7),
            "Must",
            "M",
            "FR-02; ADR-016",
            "",
            ["Broker down → events buffered and drained in order"],
        ),
        Card(
            "Heartbeat, engine registry and quarantine lifecycle",
            2,
            ["type:feature", "area:sensors", "area:engine"],
            "M4",
            (7, 7),
            "Must",
            "L",
            "§12; FR-03; FR-04; FR-17",
            "",
            ["States of Section 12.1 implemented and tested"],
        ),
        Card(
            "Per-sensor RabbitMQ users, topic permissions, user_id check",
            2,
            ["type:feature", "area:infra"],
            "M4",
            (7, 7),
            "Must",
            "M",
            "§12.2; NFR-09",
            "Implement `tools/sensor_admin.py` and `make sensor-add/revoke`.",
            ["A sensor cannot publish under another sensor_id"],
        ),
        Card(
            "RabbitMQ TLS (amqps)",
            2,
            ["type:feature", "area:infra"],
            "M4",
            (7, 7),
            "Should",
            "M",
            "§11; §17.1",
            "Remove the TEMPORARY plain-amqp note from `.env.example`.",
            ["All services connect over amqps"],
        ),
        Card(
            "Engine pipeline skeleton: Filter protocol, context, manual-ack consumer",
            1,
            ["type:feature", "area:engine"],
            "M4",
            (6, 7),
            "Must",
            "M",
            "§13; §11",
            "",
            ["Write → publish → ack order enforced", "Idempotent on event_id"],
        ),
        Card(
            "Normalizer: validation, ip_class, dedupe, whitelist, sliding windows",
            1,
            ["type:feature", "area:engine"],
            "M4",
            (7, 7),
            "Must",
            "M",
            "§13.1; FR-05",
            "",
            ["Unit tests for each step", "Zone/status read from the registry only"],
        ),
        Card(
            "attack-sim scenario scripts (brute-force etc.)",
            4,
            ["type:test", "area:test"],
            "M4",
            (6, 7),
            "Must",
            "M",
            "§30.3; §31",
            "Only targets inside attacker_net (Section 34 rule 12).",
            ["`make attack SCENARIO=bruteforce` works"],
        ),
        Card(
            "GATE: first end-to-end flow (sensor → queue → engine → decision)",
            1,
            ["type:process", "area:infra"],
            "M4",
            (7, 7),
            "Must",
            "M",
            "Plan B.7",
            "Integration day. If it does not work by end of week 7, run scope cut #1.",
            ["Demo recorded", "Tag `v0.1` created on main"],
        ),
        Card(
            "Scope cut decision #1 (end of week 7)",
            1,
            ["type:process", "area:docs"],
            "M4",
            (7, 7),
            "Must",
            "S",
            "Plan B.7",
            "Cut order: auth_log, metrics, replay, 2nd engine.",
            ["Decision recorded in docs/meetings"],
        ),
    ]
    # --- M5 · W8-9 Analysis pipeline ------------------------------------------------------------
    c += [
        Card(
            "PostgreSQL schema, Alembic migrations and DB roles",
            3,
            ["type:feature", "area:data"],
            "M5",
            (8, 8),
            "Must",
            "L",
            "§15",
            "",
            ["Additive-only migrations", "No UPDATE/DELETE on audit_log for app roles"],
        ),
        Card(
            "Audit log hash chain and make audit-verify",
            3,
            ["type:feature", "area:data"],
            "M5",
            (8, 8),
            "Must",
            "M",
            "§15; FR-14; ADR-014",
            "",
            ["Tampering is detected by verify"],
        ),
        Card(
            "Adapter interface, factory, GeoIP and mock adapters",
            3,
            ["type:feature", "area:enrichment"],
            "M5",
            (8, 8),
            "Must",
            "M",
            "§13.2; FR-06; NFR-05",
            "",
            ["Private IPs return not_applicable"],
        ),
        Card(
            "AbuseIPDB and VirusTotal adapters (tiered policy)",
            3,
            ["type:feature", "area:enrichment"],
            "M5",
            (8, 9),
            "Must",
            "M",
            "§13.2",
            "",
            ["respx-mocked tests, no internet", "VT only in the 20-79 band"],
        ),
        Card(
            "Cache-aside, token-bucket rate limiter, circuit breaker",
            3,
            ["type:feature", "area:enrichment"],
            "M5",
            (8, 9),
            "Must",
            "L",
            "FR-07; NFR-07",
            "Time logic uses an injectable Clock (Section 29).",
            ["QS-07 passes"],
        ),
        Card(
            "Weighted scoring strategy (weighted_v1)",
            1,
            ["type:feature", "area:engine"],
            "M5",
            (8, 8),
            "Must",
            "M",
            "§13.3; FR-08; NFR-10",
            "",
            ["Section 13.3 worked examples are unit tests"],
        ),
        Card(
            "Decision policy: rule order, zones, TTL escalation",
            1,
            ["type:feature", "area:engine"],
            "M5",
            (8, 9),
            "Must",
            "M",
            "§13.4; FR-09; FR-10; FR-16",
            "",
            ["Every rule of Section 13.4 has a test"],
        ),
        Card(
            "Persist decision in one transaction, publish decisions and actions",
            1,
            ["type:feature", "area:engine"],
            "M5",
            (9, 9),
            "Must",
            "M",
            "§13.5",
            "",
            ["Crash between steps loses nothing (redelivery + idempotency)"],
        ),
        Card(
            "policy.yaml loader, validation and live reload",
            1,
            ["type:feature", "area:engine"],
            "M5",
            (9, 9),
            "Should",
            "M",
            "§17.3; FR-15",
            "",
            ["Invalid file keeps old policy and raises an alert"],
        ),
        Card(
            "Graceful shutdown and engine-a/engine-b rollout",
            2,
            ["type:feature", "area:infra"],
            "M5",
            (9, 9),
            "Should",
            "M",
            "§18.3-18.4; NFR-06",
            "",
            ["`make engine-rollout` loses no events"],
        ),
    ]
    # --- M6 · W10 -------------------------------------------------------------------------------
    c += [
        Card(
            "Action agent: commands, ipset/dry-run adapters, whitelist re-check",
            3,
            ["type:feature", "area:action-agent"],
            "M6",
            (10, 10),
            "Must",
            "L",
            "§14; FR-11",
            "",
            ["Retries 1/2/4 s then BLOCK_FAILED", "EXPIRED sweep"],
        ),
        Card(
            "Panel backend: REST API and session auth",
            4,
            ["type:feature", "area:panel"],
            "M6",
            (10, 10),
            "Must",
            "L",
            "§16; FR-12",
            "argon2, CSRF, analyst/admin roles.",
            ["All writes go to audit_log"],
        ),
        Card(
            "Panel WebSocket live feed",
            4,
            ["type:feature", "area:panel"],
            "M6",
            (10, 10),
            "Must",
            "M",
            "§16; FR-13",
            "",
            ["Decisions and alerts appear live"],
        ),
        Card(
            "Panel frontend screens",
            4,
            ["type:feature", "area:panel"],
            "M6",
            (10, 10),
            "Must",
            "L",
            "§16; NFR-13",
            "Seven screens of Section 16.",
            ["Decision rationale reachable in ≤ 2 clicks"],
        ),
        Card(
            "Metrics and correlated JSON logging",
            4,
            ["type:feature", "area:infra"],
            "M6",
            (10, 10),
            "Should",
            "M",
            "§22",
            "",
            ["Metrics of Section 22.4 exposed"],
        ),
        Card(
            "Replay demo mode",
            3,
            ["type:feature", "area:enrichment"],
            "M6",
            (10, 10),
            "Should",
            "M",
            "FR-18",
            "",
            ["Real AbuseIPDB lookup shown without sending traffic"],
        ),
        Card(
            "Retention cleanup job",
            3,
            ["type:feature", "area:data"],
            "M6",
            (10, 10),
            "Could",
            "M",
            "§20.3",
            "",
            ["Runs on one instance with a lock"],
        ),
        Card(
            "Optional auth_log sensor",
            5,
            ["type:feature", "area:sensors"],
            "M6",
            (10, 10),
            "Could",
            "M",
            "§25; FR-19",
            "No pipeline code changes allowed.",
            ["QS-03 auth_log part passes"],
        ),
        Card(
            "Scope cut decision #2 (week 10)",
            1,
            ["type:process", "area:docs"],
            "M6",
            (10, 10),
            "Must",
            "S",
            "Plan B.7",
            "",
            ["Decision recorded in docs/meetings"],
        ),
    ]
    # --- M7 · W11, M8 · W12 ---------------------------------------------------------------------
    c += [
        Card(
            "Security tests: rogue sensor, spoofing, reputation, plaintext password",
            5,
            ["type:test", "area:test"],
            "M7",
            (11, 11),
            "Must",
            "M",
            "§29; QS-09-QS-11",
            "",
            ["Tests in tests/security pass in CI"],
        ),
        Card(
            "Load generator and QS-12",
            4,
            ["type:test", "area:test"],
            "M7",
            (11, 11),
            "Should",
            "M",
            "§23; QS-12",
            "",
            ["Results in docs/quality"],
        ),
        Card(
            "Quality scenario measurements QS-01…QS-12",
            4,
            ["type:test", "area:test"],
            "M7",
            (11, 11),
            "Must",
            "L",
            "§26",
            "Report misses honestly as findings.",
            ["`make quality` writes docs/quality"],
        ),
        Card(
            "ATAM analysis and final traceability matrix",
            1,
            ["type:docs", "area:docs"],
            "M7",
            (11, 11),
            "Must",
            "M",
            "§27; §28",
            "",
            ["Every FR/NFR row has a test link"],
        ),
        Card(
            "Final report",
            1,
            ["type:docs", "area:docs"],
            "M8",
            (12, 12),
            "Must",
            "L",
            "Plan B.9",
            "",
            ["All deliverables of Plan B.9 included"],
        ),
        Card(
            "Demo: make demo, two rehearsals, backup video",
            4,
            ["type:process", "area:test"],
            "M8",
            (12, 12),
            "Must",
            "M",
            "§31",
            "",
            ["Backup recording ready"],
        ),
        Card(
            "Tag release v1.0",
            1,
            ["type:process", "area:infra"],
            "M8",
            (12, 12),
            "Must",
            "S",
            "§30.1",
            "",
            ["Release notes list known limits"],
        ),
    ]
    return c


# --------------------------------------------------------------------------------------------


# --------------------------------------------------------------------------------------------
class Api:
    """Minimal GitHub REST/GraphQL client over a single kept-alive HTTPS connection."""

    def __init__(self, token: str, dry_run: bool) -> None:
        self.dry_run = dry_run
        self._token = token
        self._conn: http.client.HTTPSConnection | None = None
        self._fake = 0

    def _connection(self) -> http.client.HTTPSConnection:
        if self._conn is None:
            self._conn = http.client.HTTPSConnection(
                "api.github.com", timeout=TIMEOUT_S, context=ssl.create_default_context()
            )
        return self._conn

    def _reset(self) -> None:
        if self._conn is not None:
            self._conn.close()
        self._conn = None

    def request(self, method: str, path: str, body: Any = None, *, safe_retry: bool = True) -> Any:
        """Send a request, reconnecting on network errors.

        `safe_retry=False` is for non-idempotent POSTs: if the connection breaks after the
        request was sent, the caller must check whether it took effect before retrying.
        """
        if self.dry_run and method != "GET":
            self._fake += 1
            print(f"DRY {method} {path} {json.dumps(body)[:110] if body else ''}")
            return {"id": f"FAKE{self._fake}", "number": self._fake, "node_id": f"N{self._fake}"}
        if self.dry_run:
            return []
        data = json.dumps(body).encode() if body is not None else None
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "threatnet-seed",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        for attempt, wait_s in enumerate((*RETRY_WAITS_S, None), 1):
            sent = False
            try:
                conn = self._connection()
                conn.request(method, path, body=data, headers=headers)
                sent = True
                resp = conn.getresponse()
                raw = resp.read()
            except (TimeoutError, OSError, http.client.HTTPException) as exc:
                self._reset()
                if wait_s is None or (sent and not safe_retry):
                    raise RetryableSendError(str(exc), sent=sent) from exc
                print(
                    f"  network error ({exc.__class__.__name__}), attempt {attempt}; "
                    f"retrying in {wait_s}s ..."
                )
                time.sleep(wait_s)
                continue
            if resp.status in (403, 429) and b"rate limit" in raw.lower() and wait_s is not None:
                pause = int(resp.getheader("Retry-After") or 60)
                print(f"  rate limited, waiting {pause}s ...")
                time.sleep(pause)
                continue
            if resp.status in (502, 503, 504) and wait_s is not None:
                time.sleep(wait_s)
                continue
            if resp.status >= 400:
                raise ApiError(resp.status, raw.decode(errors="replace")[:500])
            if method != "GET":
                time.sleep(PAUSE_S)
            return json.loads(raw) if raw else {}
        raise AssertionError("unreachable")

    def graphql(self, query: str, variables: dict[str, Any] | None = None) -> Any:
        is_mutation = query.lstrip().startswith("mutation")
        if self.dry_run and not is_mutation:
            return {}
        out = self.request(
            "POST" if not self.dry_run else "GRAPHQL",
            "/graphql",
            {"query": query, "variables": variables or {}},
            safe_retry=not is_mutation,
        )
        if self.dry_run:
            return {}
        if out.get("errors"):
            raise ApiError(200, json.dumps(out["errors"])[:500])
        return out["data"]

    def paginate(self, path: str) -> list[Any]:
        items: list[Any] = []
        page = 1
        while True:
            sep = "&" if "?" in path else "?"
            chunk = self.request("GET", f"{path}{sep}per_page=100&page={page}")
            if not chunk:
                return items
            items += chunk
            page += 1


class ApiError(RuntimeError):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"HTTP {status}: {detail}")
        self.status = status


class RetryableSendError(RuntimeError):
    def __init__(self, detail: str, *, sent: bool) -> None:
        super().__init__(detail)
        self.sent = sent


OWNER_LOGIN, REPO_NAME = REPO.split("/")


def week_dates(weeks: tuple[int, int]) -> tuple[str, str]:
    start = WEEK1_MONDAY + dt.timedelta(weeks=weeks[0] - 1)
    end = WEEK1_MONDAY + dt.timedelta(weeks=weeks[1] - 1, days=6)
    return start.isoformat(), end.isoformat()


def issue_body(card: Card) -> str:
    start, end = week_dates(card.weeks)
    first, last = card.weeks
    wk = f"W{first}" if first == last else f"W{first}-{last}"
    lines = [
        (
            f"**Spec:** {card.spec} · **Owner:** {ROLES[card.role]} · **Target:** {wk} "
            f"({start} → {end}) · **Priority:** {card.priority}"
        ),
        "",
    ]
    if card.scope:
        lines += ["### Scope", card.scope, ""]
    if card.acceptance:
        lines += ["### Acceptance criteria", *[f"- [ ] {a}" for a in card.acceptance], ""]
    lines += [
        "### Definition of Done",
        "Section 30.2 checklist (it is in the PR template). Link the PR with `Closes #<this>`.",
        "",
        "<sub>Seeded by `tools/seed_github_project.py`.</sub>",
    ]
    return "\n".join(lines)


def ensure_labels(api: Api) -> None:
    have = {lb["name"] for lb in api.paginate(f"/repos/{REPO}/labels")}
    for name, (color, desc) in LABELS.items():
        body = {"color": color, "description": desc}
        if name in have:
            api.request("PATCH", f"/repos/{REPO}/labels/{urllib.parse.quote(name)}", body)
        else:
            api.request("POST", f"/repos/{REPO}/labels", {"name": name, **body})
    print(f"labels: {len(LABELS)} ensured")


def ensure_milestones(api: Api) -> dict[str, int]:
    have = {m["title"]: m["number"] for m in api.paginate(f"/repos/{REPO}/milestones?state=all")}
    numbers: dict[str, int] = {}
    for m in MILESTONES:
        if m.title not in have:
            due = WEEK1_MONDAY + dt.timedelta(weeks=m.last_week - 1, days=6)
            body = {"title": m.title, "description": m.description, "due_on": f"{due}T20:59:59Z"}
            have[m.title] = api.request("POST", f"/repos/{REPO}/milestones", body)["number"]
        numbers[m.key] = have[m.title]
    print(f"milestones: {len(MILESTONES)} ensured")
    return numbers


def ensure_project(api: Api) -> str:
    data = api.graphql(
        "query($o:String!,$r:String!){viewer{id projectsV2(first:100){nodes{id title}}}"
        "repository(owner:$o,name:$r){id}}",
        {"o": OWNER_LOGIN, "r": REPO_NAME},
    )
    if api.dry_run:
        print("DRY create project + link repo")
        return "PVT_DRY"
    for p in data["viewer"]["projectsV2"]["nodes"]:
        if p["title"] == PROJECT_TITLE:
            return str(p["id"])
    created = api.graphql(
        "mutation($o:ID!,$t:String!,$r:ID!){createProjectV2(input:{ownerId:$o,title:$t,"
        "repositoryId:$r}){projectV2{id number}}}",
        {"o": data["viewer"]["id"], "t": PROJECT_TITLE, "r": data["repository"]["id"]},
    )["createProjectV2"]["projectV2"]
    api.graphql(
        "mutation($p:ID!,$d:String!){updateProjectV2(input:{projectId:$p,shortDescription:$d})"
        "{projectV2{id}}}",
        {"p": created["id"], "d": "12-week plan. Source of truth: docs/PROJECT_SPEC.md"},
    )
    print(f"project #{created['number']} created and linked")
    return str(created["id"])


FIELDS_QUERY = (
    "query($p:ID!){node(id:$p){... on ProjectV2{fields(first:50){nodes{"
    "... on ProjectV2FieldCommon{id name dataType}"
    "... on ProjectV2SingleSelectField{options{id name}}}}}}}"
)


def load_fields(api: Api, pid: str) -> dict[str, Any]:
    if api.dry_run:
        return {}
    nodes = api.graphql(FIELDS_QUERY, {"p": pid})["node"]["fields"]["nodes"]
    return {f["name"]: f for f in nodes if f}


def ensure_fields(api: Api, pid: str) -> dict[str, Any]:
    wanted: dict[str, tuple[str, list[str]]] = {
        "Role": ("SINGLE_SELECT", list(ROLES.values())),
        "Backup": ("SINGLE_SELECT", list(ROLES.values())),
        "Priority": ("SINGLE_SELECT", ["Must", "Should", "Could"]),
        "Size": ("SINGLE_SELECT", ["S", "M", "L"]),
        "Spec ref": ("TEXT", []),
        "Start": ("DATE", []),
        "Target": ("DATE", []),
    }
    fields = load_fields(api, pid)
    for name, (dtype, opts) in wanted.items():
        if name in fields:
            continue
        variables: dict[str, Any] = {"p": pid, "n": name, "t": dtype}
        opt_arg = ""
        if opts:
            opt_arg = ",singleSelectOptions:$o"
            variables["o"] = [{"name": o, "color": "GRAY", "description": ""} for o in opts]
        decl = ",$o:[ProjectV2SingleSelectFieldOptionInput!]" if opts else ""
        api.graphql(
            f"mutation($p:ID!,$n:String!,$t:ProjectV2CustomFieldType!{decl}){{"
            f"createProjectV2Field(input:{{projectId:$p,name:$n,dataType:$t{opt_arg}}})"
            "{projectV2Field{... on ProjectV2FieldCommon{id}}}}",
            variables,
        )
    fields = load_fields(api, pid)
    status = fields.get("Status")
    if status and {o["name"] for o in status.get("options", [])} != {s[0] for s in STATUS_OPTIONS}:
        try:
            api.graphql(
                "mutation($id:ID!,$o:[ProjectV2SingleSelectFieldOptionInput!]){"
                "updateProjectV2Field(input:{fieldId:$id,singleSelectOptions:$o})"
                "{projectV2Field{... on ProjectV2SingleSelectField{id}}}}",
                {
                    "id": status["id"],
                    "o": [{"name": n, "color": c, "description": d} for n, c, d in STATUS_OPTIONS],
                },
            )
            print("status options updated")
        except ApiError as exc:
            print(f"WARNING: could not update Status options ({exc}); edit them in the UI.")
        fields = load_fields(api, pid)
    print(f"fields: {len(wanted)} ensured")
    return fields


def option_id(fields: dict[str, Any], field_name: str, option: str) -> str | None:
    for o in fields.get(field_name, {}).get("options", []):
        if o["name"] == option:
            return str(o["id"])
    return None


def set_fields(
    api: Api, pid: str, item: str, fields: dict[str, Any], card: Card, new: bool
) -> None:
    """Set all project fields of one item in a single GraphQL request.

    Status is only set on a newly created card; on a re-run it is left alone so that the
    team's progress (In progress, Done, ...) is not reset.
    """
    start, end = week_dates(card.weeks)
    selects = {
        "Role": ROLES[card.role],
        "Priority": card.priority,
        "Size": card.size,
    }
    if new:
        status = "Ready" if card.weeks[0] == 1 else "Backlog"
        if option_id(fields, "Status", status) is None:
            status = "Todo"
        selects["Status"] = status
    values: list[tuple[str, str]] = []
    for fname, value in selects.items():
        oid = option_id(fields, fname, value)
        if oid:
            values.append((fields[fname]["id"], f"{{singleSelectOptionId:{json.dumps(oid)}}}"))
        elif fname in fields:
            print(f"  WARNING: option '{value}' missing in field '{fname}'; add it in the board UI")
    for fname, kind, value in (
        ("Spec ref", "text", card.spec),
        ("Start", "date", start),
        ("Target", "date", end),
    ):
        if fname in fields:
            values.append((fields[fname]["id"], f"{{{kind}:{json.dumps(value)}}}"))
    if not values:
        return
    parts = [
        f"f{i}:updateProjectV2ItemFieldValue(input:{{projectId:{json.dumps(pid)},"
        f"itemId:{json.dumps(item)},fieldId:{json.dumps(fid)},value:{val}}})"
        "{projectV2Item{id}}"
        for i, (fid, val) in enumerate(values)
    ]
    # Setting a field value is idempotent, so this mutation may be retried safely.
    out = api.request("POST", "/graphql", {"query": "mutation{" + " ".join(parts) + "}"})
    if isinstance(out, dict) and out.get("errors"):
        raise ApiError(200, json.dumps(out["errors"])[:500])


def existing_issues(api: Api) -> dict[str, dict[str, Any]]:
    issues = api.paginate(f"/repos/{REPO}/issues?state=all")
    return {i["title"]: i for i in issues if "pull_request" not in i}


def create_issue(api: Api, card: Card, milestone: int) -> dict[str, Any]:
    body = {
        "title": card.title,
        "body": issue_body(card),
        "labels": card.labels,
        "milestone": milestone,
    }
    while True:
        try:
            return dict(api.request("POST", f"/repos/{REPO}/issues", body, safe_retry=False))
        except RetryableSendError as exc:
            if exc.sent:  # it may have been created; look before creating again
                time.sleep(5)
                found = existing_issues(api).get(card.title)
                if found:
                    return found
            print("  retrying issue creation ...")
            time.sleep(5)


def add_item(api: Api, pid: str, node_id: str) -> str:
    # Adding an item that is already on the board returns the existing item: safe to retry.
    out = api.request(
        "POST",
        "/graphql",
        {
            "query": "mutation($p:ID!,$c:ID!){addProjectV2ItemById(input:{projectId:$p,"
            "contentId:$c}){item{id}}}",
            "variables": {"p": pid, "c": node_id},
        },
    )
    if api.dry_run:
        return "ITEM_DRY"
    if out.get("errors"):
        raise ApiError(200, json.dumps(out["errors"])[:500])
    return str(out["data"]["addProjectV2ItemById"]["item"]["id"])


def gh_token() -> str:
    res = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=False)
    if res.returncode != 0 or not res.stdout.strip():
        raise SystemExit("Run `gh auth login` and `gh auth refresh -s project` first.")
    return res.stdout.strip()


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    api = Api("" if args.dry_run else gh_token(), args.dry_run)

    ensure_labels(api)
    milestones = ensure_milestones(api)
    pid = ensure_project(api)
    fields = ensure_fields(api, pid) if not args.dry_run else {}
    known = existing_issues(api) if not args.dry_run else {}
    cards = backlog()
    for n, card in enumerate(cards, 1):
        issue = known.get(card.title)
        new = issue is None
        if issue is None:
            issue = create_issue(api, card, milestones[card.milestone])
        item = add_item(api, pid, str(issue["node_id"]))
        set_fields(api, pid, item, fields, card, new)
        print(f"[{n}/{len(cards)}] {card.title}")
    print(f"done: {len(cards)} cards on '{PROJECT_TITLE}'")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
