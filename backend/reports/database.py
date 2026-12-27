
import sqlite3
import json
import uuid
from datetime import datetime
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[2] / "reports" / "scans.db"


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(DB_PATH)


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_reports (
                scan_id TEXT PRIMARY KEY,
                project TEXT NOT NULL,
                total_findings INTEGER,
                high INTEGER,
                medium INTEGER,
                critical INTEGER,
                low INTEGER,
                report_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)


def save_scan_report(report):
    initialize_database()

    scan_id = str(uuid.uuid4())
    created_at = datetime.now().isoformat()

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO scan_reports
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            report["project"],
            report["total_findings"],
            report["high"],
            report["medium"],
            report["critical"],
            report["low"],
            json.dumps(report),
            created_at
        ))

    return {
        "scan_id": scan_id,
        "created_at": created_at,
        **report
    }


def get_scan_history():
    initialize_database()

    with get_connection() as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute("""
            SELECT scan_id, project, total_findings,
                   critical, high, medium, low, created_at
            FROM scan_reports
            ORDER BY created_at DESC
        """).fetchall()

    return [dict(row) for row in rows]
