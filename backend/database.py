import sqlite3
import json
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "alertpilot.db")


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_conn() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS incidents (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at  TEXT NOT NULL,
            title       TEXT NOT NULL,
            alert_type  TEXT,
            source_ip   TEXT,
            severity    TEXT,
            confidence  INTEGER,
            summary     TEXT,
            reasoning   TEXT,
            status      TEXT DEFAULT 'open',
            action_taken TEXT,
            reviewed_by TEXT,
            alert_json  TEXT,
            enrichment_json TEXT,
            analysis_json   TEXT
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT NOT NULL,
            incident_id INTEGER,
            event_type  TEXT NOT NULL,
            description TEXT NOT NULL,
            actor       TEXT DEFAULT 'agent',
            metadata    TEXT
        );

        CREATE TABLE IF NOT EXISTS hitl_queue (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            created_at  TEXT NOT NULL,
            reason      TEXT,
            status      TEXT DEFAULT 'pending',
            reviewed_at TEXT,
            decision    TEXT,
            reviewer    TEXT DEFAULT 'analyst'
        );
        """)


def log_incident(alert: dict, enrichment: dict, analysis: dict) -> int:
    now = datetime.utcnow().isoformat()
    with get_conn() as conn:
        cur = conn.execute("""
            INSERT INTO incidents
            (created_at, title, alert_type, source_ip, severity, confidence,
             summary, reasoning, action_taken, alert_json, enrichment_json, analysis_json)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            now,
            alert.get("title", "Untitled"),
            alert.get("alert_type"),
            alert.get("source_ip"),
            analysis.get("severity"),
            analysis.get("confidence"),
            analysis.get("summary"),
            analysis.get("reasoning"),
            "pending",
            json.dumps(alert),
            json.dumps(enrichment),
            json.dumps(analysis),
        ))
        incident_id = cur.lastrowid

    audit(incident_id, "INCIDENT_CREATED", f"New {analysis.get('severity')} alert: {alert.get('title')}")
    return incident_id


def audit(incident_id: int, event_type: str, description: str, actor="agent", metadata: dict = None):
    now = datetime.utcnow().isoformat()
    with get_conn() as conn:
        conn.execute("""
            INSERT INTO audit_log (timestamp, incident_id, event_type, description, actor, metadata)
            VALUES (?,?,?,?,?,?)
        """, (now, incident_id, event_type, description, actor, json.dumps(metadata or {})))


def update_incident_action(incident_id: int, action: str, status: str = "actioned"):
    with get_conn() as conn:
        conn.execute("""
            UPDATE incidents SET action_taken=?, status=? WHERE id=?
        """, (action, status, incident_id))


def add_to_hitl_queue(incident_id: int, reason: str):
    now = datetime.utcnow().isoformat()
    with get_conn() as conn:
        conn.execute("""
            INSERT INTO hitl_queue (incident_id, created_at, reason)
            VALUES (?,?,?)
        """, (incident_id, now, reason))
    audit(incident_id, "HITL_QUEUED", f"Flagged for human review: {reason}")


def get_incidents(limit=50):
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?
        """, (limit,)).fetchall()
    return [dict(r) for r in rows]


def get_audit_log(incident_id: int = None, limit=100):
    with get_conn() as conn:
        if incident_id:
            rows = conn.execute("""
                SELECT * FROM audit_log WHERE incident_id=? ORDER BY timestamp DESC LIMIT ?
            """, (incident_id, limit)).fetchall()
        else:
            rows = conn.execute("""
                SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT ?
            """, (limit,)).fetchall()
    return [dict(r) for r in rows]


def get_hitl_queue():
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT h.*, i.title, i.severity, i.source_ip, i.summary
            FROM hitl_queue h
            JOIN incidents i ON h.incident_id = i.id
            WHERE h.status='pending'
            ORDER BY h.created_at DESC
        """).fetchall()
    return [dict(r) for r in rows]


def resolve_hitl(queue_id: int, decision: str, reviewer: str = "analyst"):
    from datetime import datetime
    now = datetime.utcnow().isoformat()
    with get_conn() as conn:
        row = conn.execute("SELECT incident_id FROM hitl_queue WHERE id=?", (queue_id,)).fetchone()
        if not row:
            return False
        incident_id = row["incident_id"]
        conn.execute("""
            UPDATE hitl_queue SET status='resolved', reviewed_at=?, decision=?, reviewer=?
            WHERE id=?
        """, (now, decision, reviewer, queue_id))
        conn.execute("UPDATE incidents SET status=? WHERE id=?", (f"reviewed:{decision}", incident_id))
    audit(incident_id, "HITL_RESOLVED", f"Analyst decision: {decision}", actor=reviewer)
    return True


def get_stats():
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        by_severity = dict(conn.execute("""
            SELECT severity, COUNT(*) FROM incidents GROUP BY severity
        """).fetchall())
        pending_hitl = conn.execute(
            "SELECT COUNT(*) FROM hitl_queue WHERE status='pending'"
        ).fetchone()[0]
        actioned = conn.execute(
            "SELECT COUNT(*) FROM incidents WHERE status='actioned'"
        ).fetchone()[0]
    return {
        "total_incidents": total,
        "by_severity": by_severity,
        "pending_hitl": pending_hitl,
        "actioned": actioned,
    }
