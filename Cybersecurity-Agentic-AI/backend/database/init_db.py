"""CLI helper to verify PostgreSQL connectivity and initialize database tables."""

import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database.connection import init_db  # noqa: E402


def main() -> int:
    """Run database schema initialization and print structured status."""
    result = init_db()
    print(json.dumps(result, indent=2))
    return 0 if result.get("connected") else 1


if __name__ == "__main__":
    raise SystemExit(main())
