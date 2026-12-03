import sqlite3
import json
import uuid

from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing

DB_PATH = Path(__file__).resolve().parents[2] / "security_events.db"


def init_db():
    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                decision TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                findings TEXT NOT NULL,
                processing_ms REAL NOT NULL
            )
        """)
        conn.commit()


def log_event(endpoint, result, processing_ms):
    event_id = str(uuid.uuid4())

    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.execute("""
            INSERT INTO security_events
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            event_id,
            datetime.now(timezone.utc).isoformat(),
            endpoint,
            result["decision"],
            result["risk_level"],
            json.dumps(result["findings"]),
            processing_ms
        ))
        conn.commit()

    return event_id


def get_events(limit=100):
    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT * FROM security_events
            ORDER BY timestamp DESC
            LIMIT ?
        """, (limit,)).fetchall()

    events = []

    for row in rows:
        event = dict(row)
        event["findings"] = json.loads(event["findings"])
        events.append(event)

    return events