
# Purpose: Store security-related application events in a local SQLite audit database.

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


# Define the audit database location.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_DIR = PROJECT_ROOT / "database"
AUDIT_DB_PATH = DATABASE_DIR / "audit_logs.db"


def initialize_audit_database():
    # Purpose: Create the audit database and its event table if they do not exist.

    DATABASE_DIR.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(AUDIT_DB_PATH) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_utc TEXT NOT NULL,
                username TEXT,
                event_type TEXT NOT NULL,
                description TEXT NOT NULL,
                status TEXT NOT NULL,
                details TEXT
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_timestamp
            ON audit_logs(timestamp_utc)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_event_type
            ON audit_logs(event_type)
        """)


def log_event(
    event_type,
    description,
    status,
    username=None,
    details=None
):
    # Purpose: Insert one security event without storing passwords, OTPs, keys or plaintext.

    allowed_statuses = {"SUCCESS", "FAILURE", "INFO"}

    if status not in allowed_statuses:
        raise ValueError("Invalid audit event status.")

    if not event_type or not description:
        raise ValueError("Event type and description are required.")

    safe_details = json.dumps(details or {}, default=str)

    timestamp = datetime.now(timezone.utc).isoformat()

    initialize_audit_database()

    with sqlite3.connect(AUDIT_DB_PATH) as connection:
        connection.execute("""
            INSERT INTO audit_logs (
                timestamp_utc,
                username,
                event_type,
                description,
                status,
                details
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            timestamp,
            username,
            event_type,
            description,
            status,
            safe_details
        ))


def get_audit_logs(limit=500):
    # Purpose: Retrieve the latest audit records for the authenticated audit viewer.

    initialize_audit_database()

    with sqlite3.connect(AUDIT_DB_PATH) as connection:
        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT
                id,
                timestamp_utc,
                username,
                event_type,
                description,
                status,
                details
            FROM audit_logs
            ORDER BY id DESC
            LIMIT ?
        """, (int(limit),)).fetchall()

    return [dict(row) for row in rows]
