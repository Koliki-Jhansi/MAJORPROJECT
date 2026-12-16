"""Phase 13A tests for NetworkEvent schema migration, idempotency, and backward compatibility."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from database.models import NetworkEvent

MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "database"
    / "migrations"
    / "001_add_network_event_telemetry_columns.py"
)
_SPEC = importlib.util.spec_from_file_location("migration_001", MIGRATION_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MIGRATION = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MIGRATION)


def test_migration_001_idempotent_and_preserves_legacy_rows(tmp_path: Path) -> None:
    """Verify migration 001 upgrades a legacy network_events table safely and idempotently."""
    db_path = tmp_path / "legacy_test.db"
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})

    # Seed a legacy network_events table without the 6 new columns
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE network_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_uid VARCHAR(128) NOT NULL UNIQUE,
                    source_type VARCHAR(32) NOT NULL DEFAULT 'csv',
                    source_ip VARCHAR(64) NOT NULL,
                    destination_ip VARCHAR(64) NOT NULL,
                    source_port INTEGER,
                    destination_port INTEGER,
                    protocol VARCHAR(32),
                    event_timestamp DATETIME NOT NULL,
                    raw_features JSON NOT NULL DEFAULT '{}',
                    raw_payload JSON,
                    status VARCHAR(32) NOT NULL DEFAULT 'ingested',
                    created_at DATETIME NOT NULL
                )
                """
            )
        )
        conn.execute(
            text(
                """
                INSERT INTO network_events (
                    event_uid, source_type, source_ip, destination_ip,
                    source_port, destination_port, protocol,
                    event_timestamp, raw_features, status, created_at
                ) VALUES (
                    'legacy-uid-1', 'csv', '0.0.0.0', '0.0.0.0',
                    NULL, 80, 'TCP',
                    '2026-12-04 12:00:00', '{"Destination Port": 80}', 'ingested', '2026-12-04 12:00:01'
                )
                """
            )
        )

    assert _MIGRATION.is_applied(engine) is False

    # First run applies all 6 columns and 3 indexes
    res1 = _MIGRATION.upgrade(engine)
    assert res1["already_applied"] is False
    assert set(res1["added_columns"]) == set(_MIGRATION.REQUIRED_COLUMNS)
    assert set(res1["created_indexes"]) == set(_MIGRATION.REQUIRED_INDEXES)
    assert res1["backfilled_ingested_at"] is True
    assert res1["verified"] is True
    assert _MIGRATION.is_applied(engine) is True

    # Second run is a no-op (idempotent)
    res2 = _MIGRATION.upgrade(engine)
    assert res2["already_applied"] is True
    assert res2["added_columns"] == []
    assert res2["created_indexes"] == []
    assert res2["backfilled_ingested_at"] is False
    assert res2["verified"] is True

    insp = inspect(engine)
    cols = {c["name"] for c in insp.get_columns("network_events")}
    idxs = {i["name"] for i in insp.get_indexes("network_events")}
    assert set(_MIGRATION.REQUIRED_COLUMNS).issubset(cols)
    assert set(_MIGRATION.REQUIRED_INDEXES).issubset(idxs)

    # Verify legacy row via ORM
    SessionLocal = sessionmaker(bind=engine)
    with SessionLocal() as db:
        row = db.query(NetworkEvent).filter(NetworkEvent.event_uid == "legacy-uid-1").one()
        assert row.timestamp_is_explicit is False
        assert row.ingested_at == row.created_at
        assert row.sensor_id is None
        assert row.capture_session_id is None
        assert row.ground_truth_label is None
        assert row.label_provenance is None

        # Verify new row with NULL sensor/capture/ground-truth is accepted
        new_row = NetworkEvent(
            event_uid="new-uid-2",
            source_type="csv",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            destination_port=22,
            protocol="TCP",
            raw_features={"Destination Port": 22},
        )
        db.add(new_row)
        db.commit()
        db.refresh(new_row)
        assert new_row.ingested_at is not None
        assert new_row.timestamp_is_explicit is False
        assert new_row.sensor_id is None
        assert new_row.ground_truth_label is None
    engine.dispose()
