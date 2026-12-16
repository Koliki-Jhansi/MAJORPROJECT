"""Migration 002: Create non-destructive approval_audit_logs table for auditable incident lifecycle history."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, inspect

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database.connection import configure_engine  # noqa: E402
from database.models import ApprovalAuditLog  # noqa: E402

MIGRATION_ID = "002_add_approval_audit_logs"


def is_applied(engine: Engine) -> bool:
    """Return True iff the approval_audit_logs table exists."""
    return inspect(engine).has_table(ApprovalAuditLog.__tablename__)


def upgrade(engine: Engine) -> dict[str, Any]:
    """Create approval_audit_logs idempotently without modifying existing tables or records."""
    insp = inspect(engine)
    if not insp.has_table("incidents") or not insp.has_table("response_actions"):
        raise RuntimeError("Base tables 'incidents' and 'response_actions' must exist first.")

    existed_before = is_applied(engine)
    ApprovalAuditLog.__table__.create(bind=engine, checkfirst=True)
    return {
        "migration_id": MIGRATION_ID,
        "already_applied": existed_before,
        "applied_now": not existed_before,
        "table_exists": is_applied(engine),
    }


def main() -> int:
    """Run migration 002 against the configured database engine."""
    engine = configure_engine()
    if engine is None:
        print(json.dumps({"error": "No database URL configured."}))
        return 1
    result = upgrade(engine)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
