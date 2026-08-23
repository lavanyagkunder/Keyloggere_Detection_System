"""
database.py
-----------
Lightweight SQLite persistence for detection alerts, so the GUI /
report generator can query history without holding everything in memory.
"""

import sqlite3
import time

from . import config


SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    pid INTEGER NOT NULL,
    process_name TEXT NOT NULL,
    exe_path TEXT,
    anomaly_score REAL,
    classifier_probability REAL,
    reason TEXT,
    acknowledged INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
"""


class AlertDatabase:
    def __init__(self, db_path: str = config.ALERT_DB_PATH):
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def record_alert(self, pid, process_name, exe_path, anomaly_score,
                      classifier_probability, reason):
        self._conn.execute(
            """INSERT INTO alerts
               (timestamp, pid, process_name, exe_path, anomaly_score,
                classifier_probability, reason)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (time.time(), pid, process_name, exe_path, anomaly_score,
             classifier_probability, reason),
        )
        self._conn.commit()

    def recent_alerts(self, limit: int = 50):
        cur = self._conn.execute(
            "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def acknowledge(self, alert_id: int):
        self._conn.execute(
            "UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,)
        )
        self._conn.commit()

    def close(self):
        self._conn.close()
