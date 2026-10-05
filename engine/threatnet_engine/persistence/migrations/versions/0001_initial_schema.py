"""Initial schema, database roles and append-only audit log.

Revision ID: 0001
Revises:
Create Date: 2026-10-05

PROJECT_SPEC Section 15, ADR-014.

ADDITIVE ONLY (PROJECT_SPEC Sections 15, 18.2): no dropping, renaming or changing the meaning of
tables and columns. tests/unit/test_migrations_additive.py enforces this.

Roles are NOLOGIN group roles. Each service connects with its own login user that is a member of
exactly one of them, e.g. `CREATE ROLE engine LOGIN PASSWORD '...' IN ROLE engine_rw;` — the
password is a secret and therefore never part of a migration.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql as pg

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


INDICATOR_STATES = (
    "DETECTED",
    "ENRICHED",
    "SCORED",
    "PENDING_APPROVAL",
    "BLOCKED",
    "BLOCK_FAILED",
    "ALERTED",
    "MONITORING",
    "EXPIRED",
)

# Least privilege per service (Section 15). Nobody gets UPDATE/DELETE on audit_log.
GRANTS: dict[str, list[tuple[str, str]]] = {
    "engine_rw": [
        ("SELECT, INSERT, DELETE", "events"),
        ("SELECT, INSERT, UPDATE, DELETE", "indicators"),  # DELETE/INSERT: retention masking
        ("SELECT, INSERT, DELETE", "enrichments"),
        ("SELECT, INSERT, DELETE", "decisions"),
        ("SELECT, INSERT, UPDATE, DELETE", "approvals"),  # UPDATE: approval timeout (UC-03 3c)
        ("SELECT, DELETE", "actions"),  # DELETE: retention only
        ("SELECT", "whitelist"),
        ("SELECT, INSERT, UPDATE", "sensors"),
        ("SELECT, INSERT", "config_versions"),
        ("SELECT, INSERT", "alerts"),
        ("SELECT, INSERT", "audit_log"),
    ],
    "panel_rw": [
        ("SELECT", "events"),
        ("SELECT, UPDATE", "indicators"),
        ("SELECT", "enrichments"),
        ("SELECT", "decisions"),
        ("SELECT, INSERT, UPDATE", "approvals"),
        ("SELECT", "actions"),
        ("SELECT, INSERT, DELETE", "whitelist"),
        ("SELECT, UPDATE", "sensors"),
        ("SELECT", "config_versions"),
        ("SELECT, UPDATE", "alerts"),
        ("SELECT, INSERT", "audit_log"),
    ],
    "action_rw": [
        ("SELECT, INSERT, UPDATE", "indicators"),
        ("SELECT", "decisions"),
        ("SELECT, INSERT, UPDATE", "actions"),
        ("SELECT", "whitelist"),
        ("SELECT, INSERT", "alerts"),
        ("SELECT, INSERT", "audit_log"),
    ],
}


def _create_tables() -> None:
    op.create_table(
        "events",
        sa.Column("event_id", sa.Uuid(), primary_key=True),
        sa.Column("schema_version", sa.String(16), nullable=False),
        sa.Column("sensor_id", sa.String(64), nullable=False),
        sa.Column("sensor_type", sa.String(32), nullable=False),
        sa.Column("sensor_zone", sa.String(16), nullable=False),
        sa.Column("sensor_status", sa.String(16), nullable=False),
        sa.Column("src_ip", pg.INET(), nullable=False),
        sa.Column("src_port", sa.Integer()),
        sa.Column("dst_port", sa.Integer()),
        sa.Column("ip_class", sa.String(16), nullable=False),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("details", pg.JSONB(), nullable=False),
        sa.Column("is_whitelisted", sa.Boolean(), nullable=False),
        sa.Column("source_confidence", sa.Double(), nullable=False),
        sa.Column("ts", TS, nullable=False),
        sa.Column("received_at", TS, nullable=False),
        sa.PrimaryKeyConstraint("event_id", name=op.f("pk_events")),
    )
    op.create_index("ix_events_src_ip_ts", "events", ["src_ip", "ts"])
    op.create_index("ix_events_received_at", "events", ["received_at"])

    op.create_table(
        "indicators",
        sa.Column("ip", pg.INET(), nullable=False),
        sa.Column("state", sa.String(20), nullable=False),
        sa.Column("current_score", sa.Integer(), nullable=False),
        sa.Column("first_seen", TS, nullable=False),
        sa.Column("last_seen", TS, nullable=False),
        sa.Column("block_count", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("ip", name=op.f("pk_indicators")),
        sa.CheckConstraint(_in("state", INDICATOR_STATES), name=op.f("ck_indicators_state")),
        sa.CheckConstraint(
            "current_score BETWEEN 0 AND 100", name=op.f("ck_indicators_current_score")
        ),
    )
    op.create_index("ix_indicators_state", "indicators", ["state"])
    op.create_index("ix_indicators_last_seen", "indicators", ["last_seen"])

    op.create_table(
        "enrichments",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("ip", pg.INET(), nullable=False),
        sa.Column("event_id", sa.Uuid()),
        sa.Column("providers", pg.JSONB(), nullable=False),
        sa.Column("internal", pg.JSONB(), nullable=False),
        sa.Column("completeness", sa.String(8), nullable=False),
        sa.Column("created_at", TS, nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_enrichments")),
        sa.CheckConstraint(
            "completeness IN ('full', 'partial', 'none')", name=op.f("ck_enrichments_completeness")
        ),
    )
    op.create_index("ix_enrichments_ip_created_at", "enrichments", ["ip", "created_at"])
    op.create_index("ix_enrichments_created_at", "enrichments", ["created_at"])

    op.create_table(
        "decisions",
        sa.Column("decision_id", sa.Uuid(), nullable=False),
        sa.Column("ip", pg.INET(), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("breakdown", pg.JSONB(), nullable=False),
        sa.Column("outcome", sa.String(20), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("strategy", sa.String(32), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("triggering_event_id", sa.Uuid(), nullable=False),
        sa.Column("enrichment_id", sa.BigInteger()),
        sa.Column("ttl_seconds", sa.Integer()),
        sa.Column("created_at", TS, nullable=False),
        sa.PrimaryKeyConstraint("decision_id", name=op.f("pk_decisions")),
        sa.CheckConstraint(
            "outcome IN ('AUTO_BLOCK', 'PENDING_APPROVAL', 'ALERT', 'MONITOR')",
            name=op.f("ck_decisions_outcome"),
        ),
        sa.CheckConstraint("score BETWEEN 0 AND 100", name=op.f("ck_decisions_score")),
    )
    op.create_index("ix_decisions_ip_created_at", "decisions", ["ip", "created_at"])
    op.create_index("ix_decisions_created_at", "decisions", ["created_at"])

    op.create_table(
        "approvals",
        sa.Column("decision_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("analyst", sa.String(64)),
        sa.Column("reason", sa.Text()),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("resolved_at", TS),
        sa.PrimaryKeyConstraint("decision_id", name=op.f("pk_approvals")),
        sa.ForeignKeyConstraint(
            ["decision_id"],
            ["decisions.decision_id"],
            name=op.f("fk_approvals_decision_id_decisions"),
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'expired')",
            name=op.f("ck_approvals_status"),
        ),
        sa.CheckConstraint(
            "status <> 'rejected' OR reason IS NOT NULL", name=op.f("ck_approvals_reject_reason")
        ),
    )
    op.create_index("ix_approvals_status_created_at", "approvals", ["status", "created_at"])

    op.create_table(
        "actions",
        sa.Column("command_id", sa.Uuid(), nullable=False),
        sa.Column("decision_id", sa.Uuid()),
        sa.Column("ip", pg.INET(), nullable=False),
        sa.Column("action", sa.String(8), nullable=False),
        sa.Column("actor", sa.String(80), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("ttl_seconds", sa.Integer()),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("error", sa.Text()),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("executed_at", TS),
        sa.Column("expires_at", TS),
        sa.PrimaryKeyConstraint("command_id", name=op.f("pk_actions")),
        sa.CheckConstraint("action IN ('BLOCK', 'UNBLOCK')", name=op.f("ck_actions_action")),
        sa.CheckConstraint(
            "status IN ('executed', 'failed', 'skipped_whitelisted')",
            name=op.f("ck_actions_status"),
        ),
        sa.CheckConstraint(
            "actor = 'system' OR actor LIKE 'analyst:_%'", name=op.f("ck_actions_actor")
        ),
    )
    op.create_index("ix_actions_ip_created_at", "actions", ["ip", "created_at"])
    op.create_index("ix_actions_status_expires_at", "actions", ["status", "expires_at"])

    op.create_table(
        "whitelist",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("cidr", pg.CIDR(), nullable=False),
        sa.Column("note", sa.Text()),
        sa.Column("added_by", sa.String(80), nullable=False),
        sa.Column("created_at", TS, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_whitelist")),
        sa.UniqueConstraint("cidr", name=op.f("uq_whitelist_cidr")),
    )

    op.create_table(
        "audit_log",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("ts", TS, nullable=False),
        sa.Column("actor", sa.String(80), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("target", sa.String(255), nullable=False),
        sa.Column("payload", pg.JSONB(), nullable=False),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("hash", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_log")),
        sa.UniqueConstraint("hash", name=op.f("uq_audit_log_hash")),
        sa.CheckConstraint("hash ~ '^[0-9a-f]{64}$'", name=op.f("ck_audit_log_hash_hex")),
        sa.CheckConstraint("prev_hash ~ '^[0-9a-f]{64}$'", name=op.f("ck_audit_log_prev_hash_hex")),
    )

    op.create_table(
        "sensors",
        sa.Column("sensor_id", sa.String(64), nullable=False),
        sa.Column("sensor_type", sa.String(32), nullable=False),
        sa.Column("zone", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("agent_version", sa.String(32), nullable=False),
        sa.Column("first_seen", TS, nullable=False),
        sa.Column("last_heartbeat_at", TS),
        sa.Column("approved_by", sa.String(80)),
        sa.Column("approved_at", TS),
        sa.PrimaryKeyConstraint("sensor_id", name=op.f("pk_sensors")),
        sa.CheckConstraint(
            "status IN ('QUARANTINED', 'ACTIVE', 'OFFLINE', 'DISABLED', 'REJECTED')",
            name=op.f("ck_sensors_status"),
        ),
    )

    op.create_table(
        "config_versions",
        sa.Column("version", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column("content", pg.JSONB(), nullable=False),
        sa.Column("loaded_at", TS, nullable=False),
        sa.Column("loaded_by", sa.String(80), nullable=False),
        sa.PrimaryKeyConstraint("version", name=op.f("pk_config_versions")),
    )

    op.create_table(
        "alerts",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("ts", TS, nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("type", sa.String(64), nullable=False),
        sa.Column("target", sa.String(255)),
        sa.Column("details", pg.JSONB(), nullable=False),
        sa.Column("acknowledged_by", sa.String(80)),
        sa.Column("acknowledged_at", TS),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alerts")),
        sa.CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')", name=op.f("ck_alerts_severity")
        ),
    )
    op.create_index("ix_alerts_ts", "alerts", ["ts"])


def _create_roles() -> None:
    for role, grants in GRANTS.items():
        op.execute(
            f"DO $$ BEGIN "
            f"IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') THEN "
            f"CREATE ROLE {role} NOLOGIN; END IF; END $$"
        )
        op.execute(f"GRANT USAGE ON SCHEMA public TO {role}")
        for privileges, table in grants:
            op.execute(f"GRANT {privileges} ON {table} TO {role}")
        # Identity columns (alerts, enrichments, audit_log, whitelist) need their sequences.
        op.execute(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}")


def _protect_audit_log() -> None:
    op.execute("REVOKE ALL ON audit_log FROM PUBLIC")
    op.execute(
        "CREATE FUNCTION audit_log_append_only() RETURNS trigger LANGUAGE plpgsql AS $$ "
        "BEGIN RAISE EXCEPTION 'audit_log is append-only (ADR-014): % rejected', TG_OP; END $$"
    )
    op.execute(
        "CREATE TRIGGER audit_log_no_update_delete BEFORE UPDATE OR DELETE ON audit_log "
        "FOR EACH ROW EXECUTE FUNCTION audit_log_append_only()"
    )
    op.execute(
        "CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log "
        "FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only()"
    )


def upgrade() -> None:
    _create_tables()
    _create_roles()
    _protect_audit_log()


def downgrade() -> None:
    raise NotImplementedError("migrations are additive only; restore from a backup instead")
