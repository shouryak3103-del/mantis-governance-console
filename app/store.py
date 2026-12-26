"""Persistence: users, owner-scoped scans, append-only audit log.

Backed by SQLite for local runs and by PostgreSQL when ``DATABASE_URL`` is set. The
database is shared state: on serverless hosting every instance must see the same rows,
otherwise a session is valid on one instance and unknown on the next.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from typing import Any

from . import db
from .db import IS_POSTGRES

# Kept as a module attribute so callers and tests can repoint the SQLite file.
DB_PATH = db.DB_PATH

_lock = threading.Lock()

# PostgreSQL needs real column types; SQLite is happy with anything.
_USERS_DDL = """
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        name TEXT DEFAULT '',
        password_hash TEXT NOT NULL,
        created_at {real} NOT NULL,
        tutorial_seen INTEGER NOT NULL DEFAULT 0
    )
"""
_SCANS_DDL = """
    CREATE TABLE IF NOT EXISTS scans (
        id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL DEFAULT '',
        host TEXT NOT NULL,
        company TEXT DEFAULT '',
        created_at {real} NOT NULL,
        posture_grade TEXT DEFAULT '',
        risk_score {real} DEFAULT 0,
        payload TEXT NOT NULL
    )
"""
_MONITORS_DDL = """
    CREATE TABLE IF NOT EXISTS monitors (
        id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL,
        company TEXT DEFAULT '',
        host TEXT NOT NULL,
        cadence_minutes INTEGER NOT NULL DEFAULT 1440,
        enabled INTEGER NOT NULL DEFAULT 1,
        webhook_url TEXT DEFAULT '',
        alert_email TEXT DEFAULT '',
        created_at {real} NOT NULL,
        last_run_at {real} DEFAULT 0,
        next_run_at {real} NOT NULL,
        last_grade TEXT DEFAULT '',
        last_risk {real} DEFAULT 0,
        baseline_run_id TEXT DEFAULT '',
        note TEXT DEFAULT ''
    )
"""
_MONITOR_RUNS_DDL = """
    CREATE TABLE IF NOT EXISTS monitor_runs (
        id TEXT PRIMARY KEY,
        monitor_id TEXT NOT NULL,
        ran_at {real} NOT NULL,
        grade TEXT DEFAULT '',
        risk {real} DEFAULT 0,
        findings_count INTEGER DEFAULT 0,
        drift TEXT NOT NULL,
        payload TEXT NOT NULL
    )
"""
_ALERTS_DDL = """
    CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,
        monitor_id TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        host TEXT NOT NULL,
        created_at {real} NOT NULL,
        severity TEXT NOT NULL,
        kind TEXT NOT NULL,
        title TEXT NOT NULL,
        detail TEXT DEFAULT '',
        dedupe_key TEXT NOT NULL,
        acknowledged INTEGER NOT NULL DEFAULT 0,
        delivered TEXT DEFAULT '',
        delivery_error TEXT DEFAULT ''
    )
"""

_AUDIT_DDL = """
    CREATE TABLE IF NOT EXISTS audit_log (
        id {serial} PRIMARY KEY,
        ts {real} NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT DEFAULT '',
        detail TEXT DEFAULT ''
    )
"""


def _ddl(template: str) -> str:
    return template.format(
        real="DOUBLE PRECISION" if IS_POSTGRES else "REAL",
        serial="BIGSERIAL" if IS_POSTGRES else "INTEGER",
    )


def _connect() -> db.Connection:
    """Return a connection for whichever backend is configured."""
    global DB_PATH
    # A caller may have repointed the SQLite file; keep the driver in step.
    if db.DB_PATH != DB_PATH:
        db.DB_PATH = DB_PATH
    return db.connect()


def init_db() -> None:
    with _lock, _connect() as conn:
        for statement in (
            _ddl(_USERS_DDL), _ddl(_SCANS_DDL), _ddl(_AUDIT_DDL),
            _ddl(_MONITORS_DDL), _ddl(_MONITOR_RUNS_DDL), _ddl(_ALERTS_DDL),
        ):
            conn.script(statement)
        conn.script("CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC)")
        conn.script("CREATE INDEX IF NOT EXISTS idx_scans_owner ON scans(owner_id, created_at DESC)")
        conn.script("CREATE INDEX IF NOT EXISTS idx_monitors_due ON monitors(enabled, next_run_at)")
        conn.script("CREATE INDEX IF NOT EXISTS idx_runs_monitor ON monitor_runs(monitor_id, ran_at DESC)")
        conn.script("CREATE INDEX IF NOT EXISTS idx_alerts_owner ON alerts(owner_id, created_at DESC)")
        conn.script("CREATE INDEX IF NOT EXISTS idx_alerts_dedupe ON alerts(dedupe_key)")
        _migrate(conn)


def _migrate(conn: db.Connection) -> None:
    """Add columns that predate the current schema. Safe to run on every boot."""
    if "tutorial_seen" not in conn.columns("users"):
        conn.execute("ALTER TABLE users ADD COLUMN tutorial_seen INTEGER NOT NULL DEFAULT 0")


# --- users ------------------------------------------------------------------------
def create_user(email: str, name: str, password_hash: str) -> dict:
    user_id = uuid.uuid4().hex[:16]
    with _lock, _connect() as conn:
        conn.execute(
            "INSERT INTO users (id, email, name, password_hash, created_at) VALUES (?,?,?,?,?)",
            (user_id, email.lower().strip(), name.strip(), password_hash, time.time()),
        )
    return {"id": user_id, "email": email.lower().strip(), "name": name.strip()}


def get_user_by_email(email: str) -> dict | None:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (email.lower().strip(),)).fetchone()
    return dict(row) if row else None


def get_user(user_id: str) -> dict | None:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return dict(row) if row else None


def set_tutorial_seen(user_id: str) -> None:
    with _lock, _connect() as conn:
        conn.execute("UPDATE users SET tutorial_seen = 1 WHERE id = ?", (user_id,))


def count_users() -> int:
    with _connect() as conn:
        return conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]


# --- scans ------------------------------------------------------------------------
def save_scan(owner_id: str, host: str, company: str, payload: dict[str, Any]) -> str:
    scan_id = uuid.uuid4().hex[:16]
    scores = payload.get("scores", {}) or {}
    with _lock, _connect() as conn:
        conn.execute(
            "INSERT INTO scans (id, owner_id, host, company, created_at, posture_grade, risk_score, payload) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (scan_id, owner_id, host, company, time.time(), scores.get("grade", ""),
             float(scores.get("risk_score", 0) or 0), json.dumps(payload)),
        )
    return scan_id


def list_scans(owner_id: str, limit: int = 25) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT id, host, company, created_at, posture_grade, risk_score FROM scans "
            "WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?",
            (owner_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def get_scan(scan_id: str, owner_id: str) -> dict | None:
    with _connect() as conn:
        row = conn.execute(
            "SELECT payload FROM scans WHERE id = ? AND owner_id = ?", (scan_id, owner_id)
        ).fetchone()
    return json.loads(row["payload"]) if row else None


def audit(actor: str, action: str, target: str = "", detail: str = "") -> None:
    with _lock, _connect() as conn:
        conn.execute(
            "INSERT INTO audit_log (ts, actor, action, target, detail) VALUES (?,?,?,?,?)",
            (time.time(), actor, action, target, detail[:2000]),
        )


def recent_audit(owner_id: str, limit: int = 50) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT ts, actor, action, target, detail FROM audit_log "
            "WHERE actor = ? OR actor = 'system' ORDER BY id DESC LIMIT ?",
            (owner_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def stats(owner_id: str) -> dict:
    with _connect() as conn:
        total = conn.execute(
            "SELECT COUNT(*) AS c FROM scans WHERE owner_id = ?", (owner_id,)
        ).fetchone()["c"]
        avg = conn.execute(
            "SELECT AVG(risk_score) AS a FROM scans WHERE owner_id = ?", (owner_id,)
        ).fetchone()["a"] or 0
        worst = conn.execute(
            "SELECT host, posture_grade, risk_score FROM scans WHERE owner_id = ? "
            "ORDER BY risk_score DESC LIMIT 1",
            (owner_id,),
        ).fetchone()
        open_high = conn.execute(
            "SELECT COUNT(*) AS c FROM scans WHERE owner_id = ? AND risk_score >= 60",
            (owner_id,),
        ).fetchone()["c"]
    return {
        "scans": total,
        "avg_risk": round(float(avg), 1),
        "worst": dict(worst) if worst else None,
        "critical_targets": open_high,
    }


# --- sentinel: monitors, runs, alerts ---------------------------------------------
def create_monitor(owner_id: str, host: str, company: str, cadence_minutes: int,
                   webhook_url: str = "", alert_email: str = "", note: str = "") -> dict:
    monitor_id = uuid.uuid4().hex[:16]
    now = time.time()
    with _lock, _connect() as conn:
        conn.execute(
            "INSERT INTO monitors (id, owner_id, company, host, cadence_minutes, enabled, "
            "webhook_url, alert_email, created_at, next_run_at, note) "
            "VALUES (?,?,?,?,?,1,?,?,?,?,?)",
            (monitor_id, owner_id, company, host, int(cadence_minutes), webhook_url,
             alert_email, now, now, note),
        )
    return get_monitor(monitor_id) or {}


def get_monitor(monitor_id: str) -> dict | None:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
    return dict(row) if row else None


def list_monitors(owner_id: str) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM monitors WHERE owner_id = ? ORDER BY created_at DESC", (owner_id,)
        ).fetchall()
    return [dict(r) for r in rows]


def delete_monitor(monitor_id: str, owner_id: str) -> bool:
    with _lock, _connect() as conn:
        cur = conn.execute(
            "DELETE FROM monitors WHERE id = ? AND owner_id = ?", (monitor_id, owner_id)
        )
    return cur.rowcount > 0


def set_monitor_enabled(monitor_id: str, owner_id: str, enabled: bool) -> bool:
    with _lock, _connect() as conn:
        cur = conn.execute(
            "UPDATE monitors SET enabled = ?, next_run_at = ? WHERE id = ? AND owner_id = ?",
            (1 if enabled else 0, time.time(), monitor_id, owner_id),
        )
    return cur.rowcount > 0


def due_monitors(now: float | None = None, limit: int = 10) -> list[dict]:
    """Enabled monitors whose next run has arrived."""
    now = time.time() if now is None else now
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM monitors WHERE enabled = 1 AND next_run_at <= ? "
            "ORDER BY next_run_at ASC LIMIT ?",
            (now, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def record_run(monitor_id: str, grade: str, risk: float, findings_count: int,
               drift: dict, payload: dict, next_run_at: float) -> str:
    run_id = uuid.uuid4().hex[:16]
    with _lock, _connect() as conn:
        conn.execute(
            "INSERT INTO monitor_runs (id, monitor_id, ran_at, grade, risk, findings_count, "
            "drift, payload) VALUES (?,?,?,?,?,?,?,?)",
            (run_id, monitor_id, time.time(), grade, float(risk), int(findings_count),
             json.dumps(drift, default=str), json.dumps(payload, default=str)),
        )
        conn.execute(
            "UPDATE monitors SET last_run_at = ?, next_run_at = ?, last_grade = ?, last_risk = ? "
            "WHERE id = ?",
            (time.time(), next_run_at, grade, float(risk), monitor_id),
        )
    return run_id


def last_run(monitor_id: str) -> dict | None:
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM monitor_runs WHERE monitor_id = ? ORDER BY ran_at DESC LIMIT 1",
            (monitor_id,),
        ).fetchone()
    if not row:
        return None
    data = dict(row)
    data["drift"] = json.loads(data.get("drift") or "{}")
    data["payload"] = json.loads(data.get("payload") or "{}")
    return data


def previous_run(monitor_id: str, before_run_id: str) -> dict | None:
    """The run immediately preceding ``before_run_id`` - the baseline to diff against."""
    with _connect() as conn:
        current = conn.execute(
            "SELECT ran_at FROM monitor_runs WHERE id = ?", (before_run_id,)
        ).fetchone()
        if not current:
            return None
        row = conn.execute(
            "SELECT * FROM monitor_runs WHERE monitor_id = ? AND ran_at < ? "
            "ORDER BY ran_at DESC LIMIT 1",
            (monitor_id, current["ran_at"]),
        ).fetchone()
    if not row:
        return None
    data = dict(row)
    data["drift"] = json.loads(data.get("drift") or "{}")
    data["payload"] = json.loads(data.get("payload") or "{}")
    return data


def monitor_runs(monitor_id: str, limit: int = 20) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT id, ran_at, grade, risk, findings_count FROM monitor_runs "
            "WHERE monitor_id = ? ORDER BY ran_at DESC LIMIT ?",
            (monitor_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def add_alert(monitor: dict, severity: str, kind: str, title: str, detail: str,
              dedupe_key: str) -> dict | None:
    """Insert an alert unless the same issue is already open for this monitor."""
    with _lock, _connect() as conn:
        existing = conn.execute(
            "SELECT id FROM alerts WHERE dedupe_key = ? AND acknowledged = 0 LIMIT 1",
            (dedupe_key,),
        ).fetchone()
        if existing:
            return None
        alert_id = uuid.uuid4().hex[:16]
        conn.execute(
            "INSERT INTO alerts (id, monitor_id, owner_id, host, created_at, severity, kind, "
            "title, detail, dedupe_key, acknowledged) VALUES (?,?,?,?,?,?,?,?,?,?,0)",
            (alert_id, monitor["id"], monitor["owner_id"], monitor["host"], time.time(),
             severity, kind, title[:200], detail[:2000], dedupe_key),
        )
    return get_alert(alert_id)


def get_alert(alert_id: str) -> dict | None:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    return dict(row) if row else None


def list_alerts(owner_id: str, limit: int = 50, since: float = 0.0,
                only_open: bool = False) -> list[dict]:
    sql = "SELECT * FROM alerts WHERE owner_id = ? AND created_at >= ?"
    params: list = [owner_id, since]
    if only_open:
        sql += " AND acknowledged = 0"
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    with _connect() as conn:
        rows = conn.execute(sql, tuple(params)).fetchall()
    return [dict(r) for r in rows]


def acknowledge_alert(alert_id: str, owner_id: str) -> bool:
    with _lock, _connect() as conn:
        cur = conn.execute(
            "UPDATE alerts SET acknowledged = 1 WHERE id = ? AND owner_id = ?",
            (alert_id, owner_id),
        )
    return cur.rowcount > 0


def mark_alert_delivery(alert_id: str, delivered: str, error: str = "") -> None:
    with _lock, _connect() as conn:
        conn.execute(
            "UPDATE alerts SET delivered = ?, delivery_error = ? WHERE id = ?",
            (delivered, error[:500], alert_id),
        )


def sentinel_summary(owner_id: str) -> dict:
    with _connect() as conn:
        monitors = conn.execute(
            "SELECT COUNT(*) AS c FROM monitors WHERE owner_id = ?", (owner_id,)
        ).fetchone()["c"]
        active = conn.execute(
            "SELECT COUNT(*) AS c FROM monitors WHERE owner_id = ? AND enabled = 1", (owner_id,)
        ).fetchone()["c"]
        open_alerts = conn.execute(
            "SELECT COUNT(*) AS c FROM alerts WHERE owner_id = ? AND acknowledged = 0", (owner_id,)
        ).fetchone()["c"]
        critical = conn.execute(
            "SELECT COUNT(*) AS c FROM alerts WHERE owner_id = ? AND acknowledged = 0 "
            "AND severity = 'critical'", (owner_id,)
        ).fetchone()["c"]
    return {"monitors": monitors, "active": active, "open_alerts": open_alerts,
            "critical_alerts": critical}
