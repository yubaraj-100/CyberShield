"""Database helpers for CyberShield (SQLite, no ORM)."""
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "cybershield.db"
SCHEMA_PATH = BASE_DIR / "schema.sql"

BUSY_TIMEOUT_MS = 10_000


def get_db_connection(db_path=None):
    """Open a connection with foreign keys on and a lock-wait timeout.

    Do NOT set journal_mode here: WAL is stored in the database file and is
    set once in init_db().
    """
    path = DB_PATH if db_path is None else db_path
    conn = sqlite3.connect(path, timeout=BUSY_TIMEOUT_MS / 1000)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS};")
    return conn


def _ensure_columns(conn):
    """Add newer columns to an existing CyberShield database without deleting data."""
    existing = {
        row["name"] for row in conn.execute("PRAGMA table_info(breaker_settings)")
    }
    additions = {
        "mode": "TEXT NOT NULL DEFAULT 'detect' CHECK (mode IN ('detect','block'))",
        "allowlist": "TEXT NOT NULL DEFAULT '[]'",
    }
    for name, definition in additions.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE breaker_settings ADD COLUMN {name} {definition}")


def init_db(db_path=None):
    """Create the tables from schema.sql and switch the file to WAL mode (once)."""
    conn = get_db_connection(db_path)
    try:
        mode = conn.execute("PRAGMA journal_mode = WAL;").fetchone()[0]
        if str(mode).lower() != "wal":
            raise RuntimeError(f"Could not enable WAL mode (got: {mode})")
        with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
            conn.executescript(f.read())
        _ensure_columns(conn)
        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
    print("Database initialized successfully.")