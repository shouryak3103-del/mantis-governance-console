"""SQLite persistence: users, owner-scoped scans, append-only audit log."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from typing import Any

from .config import DB_PATH

_lock = threading.Lock()


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=15000")  # two server processes share this file
    return conn


def init_db() -> None:
    with _lock, _connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                name TEXT DEFAULT '',
                password_hash TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL DEFAULT '',
                host TEXT NOT NULL,
                company TEXT DEFAULT '',
                created_at REAL NOT NULL,
                posture_grade TEXT DEFAULT '',
                risk_score REAL DEFAULT 0,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT DEFAULT '',
                detail TEXT DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_scans_owner ON scans(owner_id, created_at DESC);
            """
        )
        _migrate(conn)


def _migrate(conn: sqlite3.Connection) -> None:
    """Add columns that predate the current schema. Safe to run on every boot."""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
    if "tutorial_seen" not in columns:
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
