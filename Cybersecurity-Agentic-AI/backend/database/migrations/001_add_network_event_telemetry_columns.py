"""Migration 001: Add telemetry provenance, session, and ground-truth columns + indexes to network_events.

Idempotent, backward-compatible migration supporting both PostgreSQL and SQLite.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, inspect, text

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database.connection import configure_engine  # noqa: E402

MIGRATION_ID = "001_add_network_event_telemetry_columns"

REQUIRED_COLUMNS = (
    "ingested_at",
    "timestamp_is_explicit",
    "sensor_id",
    "capture_session_id",
    "ground_truth_label",
    "label_provenance",
)

REQUIRED_INDEXES = (
    "ix_network_events_capture_session_ts",
    "ix_network_events_src_ip_ts",
    "ix_network_events_dst_ip_port_ts",
)


def is_applied(engine: Engine) -> bool:
    """Return True iff all six columns and three composite indexes already exist."""
    insp = inspect(engine)
    if not insp.has_table("network_events"):
        return False
    existing_cols = {c["name"] for c in insp.get_columns("network_events")}
    existing_idxs = {i["name"] for i in insp.get_indexes("network_events")}
    return all(c in existing_cols for c in REQUIRED_COLUMNS) and all(
        idx in existing_idxs for idx in REQUIRED_INDEXES
    )


def upgrade(engine: Engine) -> dict[str, Any]:
    """Apply migration 001 idempotently without modifying existing event data."""
    insp = inspect(engine)
    if not insp.has_table("network_events"):
        raise RuntimeError("Table 'network_events' does not exist; initialize base schema first.")

    dialect = engine.dialect.name
    existing_cols = {c["name"] for c in insp.get_columns("network_events")}
    existing_idxs = {i["name"] for i in insp.get_indexes("network_events")}

    added_columns: list[str] = []
    created_indexes: list[str] = []
    backfilled_ingested_at = False

    if dialect == "postgresql":
        col_defs = [
            ("ingested_at", "TIMESTAMPTZ NOT NULL DEFAULT NOW()"),
            ("timestamp_is_explicit", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("sensor_id", "VARCHAR(64)"),
            ("capture_session_id", "VARCHAR(64)"),
            ("ground_truth_label", "VARCHAR(64)"),
            ("label_provenance", "VARCHAR(32)"),
        ]
    else:
        # SQLite / generic fallback for isolated unit tests (SQLite forbids non-constant ADD COLUMN defaults)
        col_defs = [
            ("ingested_at", "DATETIME"),
            ("timestamp_is_explicit", "BOOLEAN NOT NULL DEFAULT 0"),
            ("sensor_id", "VARCHAR(64)"),
            ("capture_session_id", "VARCHAR(64)"),
            ("ground_truth_label", "VARCHAR(64)"),
            ("label_provenance", "VARCHAR(32)"),
        ]

    index_defs = [
        (
            "ix_network_events_capture_session_ts",
            "capture_session_id, event_timestamp",
        ),
        (
            "ix_network_events_src_ip_ts",
            "source_ip, event_timestamp",
        ),
        (
            "ix_network_events_dst_ip_port_ts",
            "destination_ip, destination_port, event_timestamp",
        ),
    ]

    with engine.begin() as conn:
        for col_name, col_type in col_defs:
            if col_name not in existing_cols:
                if dialect == "postgresql":
                    conn.execute(
                        text(f"ALTER TABLE network_events ADD COLUMN IF NOT EXISTS {col_name} {col_type}")
                    )
                else:
                    conn.execute(
                        text(f"ALTER TABLE network_events ADD COLUMN {col_name} {col_type}")
                    )
                added_columns.append(col_name)

        # Preserve original ingestion time for legacy rows when ingested_at is newly added
        if "ingested_at" in added_columns:
            conn.execute(text("UPDATE network_events SET ingested_at = created_at"))
            backfilled_ingested_at = True

        for idx_name, idx_cols in index_defs:
            if idx_name not in existing_idxs:
                conn.execute(
                    text(
                        f"CREATE INDEX IF NOT EXISTS {idx_name} ON network_events ({idx_cols})"
                    )
                )
                created_indexes.append(idx_name)

    return {
        "migration_id": MIGRATION_ID,
        "already_applied": len(added_columns) == 0 and len(created_indexes) == 0,
        "added_columns": added_columns,
        "created_indexes": created_indexes,
        "backfilled_ingested_at": backfilled_ingested_at,
        "verified": is_applied(engine),
    }


def downgrade_sql() -> list[str]:
    """Return explicit PostgreSQL rollback statements (for reference; do not run on sole DB)."""
    return [
        "DROP INDEX IF EXISTS ix_network_events_dst_ip_port_ts;",
        "DROP INDEX IF EXISTS ix_network_events_src_ip_ts;",
        "DROP INDEX IF EXISTS ix_network_events_capture_session_ts;",
        "ALTER TABLE network_events DROP COLUMN IF EXISTS label_provenance;",
        "ALTER TABLE network_events DROP COLUMN IF EXISTS ground_truth_label;",
        "ALTER TABLE network_events DROP COLUMN IF EXISTS capture_session_id;",
        "ALTER TABLE network_events DROP COLUMN IF EXISTS sensor_id;",
        "ALTER TABLE network_events DROP COLUMN IF EXISTS timestamp_is_explicit;",
        "ALTER TABLE network_events DROP COLUMN IF EXISTS ingested_at;",
    ]


def main() -> int:
    """Execute migration 001 against the configured database."""
    engine = configure_engine()
    if engine is None:
        print(json.dumps({"error": "DATABASE_URL is not configured."}))
        return 1
    result = upgrade(engine)
    print(json.dumps(result, indent=2))
    return 0 if result["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
