"""Database access: SQLite for local runs, PostgreSQL when DATABASE_URL is set.

Serverless platforms give every function instance its own ephemeral filesystem, so a
local SQLite file is not shared between instances: an account created on one instance
is invisible to the next request, which bounces the user straight back to sign-in.
Point ``DATABASE_URL`` at a real PostgreSQL database (Neon, Supabase, RDS, ...) and
every instance reads and writes the same rows.

Both backends are driven through one small interface so ``store.py`` stays readable:
``connect()`` returns a context manager whose ``execute()`` yields dict rows, and
placeholders are always written as ``?`` (translated to ``%s`` for PostgreSQL).
"""

from __future__ import annotations

import os
import sqlite3
import ssl
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .config import DB_PATH

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()

# A pooler URL (Neon "-pooler", Supabase ":6543") is the right choice on serverless:
# many short-lived function instances, each opening its own connection.
IS_POSTGRES = DATABASE_URL.startswith(("postgres://", "postgresql://"))


class Cursor:
    """Uniform cursor: rows always come back as plain dicts."""

    __slots__ = ("_cur", "_columns")

    def __init__(self, cur: Any, columns: list[str] | None = None) -> None:
        self._cur = cur
        self._columns = columns or []

    def fetchone(self) -> dict | None:
        row = self._cur.fetchone()
        if row is None:
            return None
        return _as_dict(row, self._cur, self._columns)

    def fetchall(self) -> list[dict]:
        return [_as_dict(row, self._cur, self._columns) for row in self._cur.fetchall()]

    @property
    def rowcount(self) -> int:
        return getattr(self._cur, "rowcount", 0) or 0


def _as_dict(row: Any, cur: Any, columns: list[str]) -> dict:
    if isinstance(row, dict):
        return row
    if isinstance(row, sqlite3.Row):
        return dict(row)
    names = columns or [d[0] for d in (getattr(cur, "description", None) or [])]
    return dict(zip(names, row))


class Connection:
    """Context manager that commits on success, rolls back on error and always closes."""

    __slots__ = ("_raw", "_is_pg", "_closed")

    def __init__(self, raw: Any, is_pg: bool) -> None:
        self._raw = raw
        self._is_pg = is_pg
        self._closed = False

    def execute(self, sql: str, params: tuple | list = ()) -> Cursor:
        if self._is_pg:
            cur = self._raw.cursor()
            cur.execute(sql.replace("?", "%s"), tuple(params))
            return Cursor(cur)
        cur = self._raw.execute(sql, tuple(params))
        return Cursor(cur)

    def script(self, sql: str) -> None:
        """Run several statements. Both backends need them executed one at a time."""
        if not self._is_pg:
            self._raw.executescript(sql)
            return
        for statement in _split_statements(sql):
            self.execute(statement)

    def columns(self, table: str) -> set[str]:
        if self._is_pg:
            rows = self.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_name = ?",
                (table,),
            ).fetchall()
            return {row["column_name"] for row in rows}
        return {row["name"] for row in self.execute(f"PRAGMA table_info({table})").fetchall()}

    def __enter__(self) -> "Connection":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._closed:
            return
        try:
            if exc_type is None:
                self._raw.commit()
            else:
                self._raw.rollback()
        finally:
            try:
                self._raw.close()
            finally:
                self._closed = True


def _split_statements(sql: str) -> list[str]:
    return [part.strip() for part in sql.split(";") if part.strip()]


def _ssl_context(sslmode: str) -> ssl.SSLContext | None:
    """TLS for the database link, following libpq's ``sslmode`` semantics.

    This matters: ``require`` means *encrypt without verifying the certificate*, which
    is what every hosted Postgres connection string assumes. Treating ``require`` as
    verification (as an earlier version did) fails against Supabase's pooler, whose
    chain does not validate against the runtime's CA store.

    - ``disable``            plaintext, no TLS
    - ``require``/``prefer``/``allow``  encrypted, certificate not verified
    - ``verify-ca``          encrypted, chain verified
    - ``verify-full``        encrypted, chain verified and hostname matched
    """
    if sslmode == "disable":
        return None

    if sslmode in ("verify-ca", "verify-full"):
        try:
            import certifi

            context = ssl.create_default_context(cafile=certifi.where())
        except Exception:
            context = ssl.create_default_context()
        if sslmode == "verify-ca":
            context.check_hostname = False
        return context

    # require / prefer / allow: encrypt, do not verify (libpq behaviour).
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _postgres_kwargs(url: str) -> dict:
    parsed = urlparse(url)
    query = parse_qs(parsed.query)
    sslmode = (query.get("sslmode", ["require"])[0] or "require").lower()

    kwargs: dict[str, Any] = {
        "user": unquote(parsed.username or ""),
        "password": unquote(parsed.password or ""),
        "host": parsed.hostname or "localhost",
        "port": parsed.port or 5432,
        "database": (parsed.path or "/postgres").lstrip("/") or "postgres",
        "timeout": 15,
    }

    context = _ssl_context(sslmode)
    if context is not None:
        kwargs["ssl_context"] = context
    return kwargs


def _connect_postgres() -> Connection:
    import pg8000.dbapi  # imported lazily so SQLite deployments need no driver

    return Connection(pg8000.dbapi.connect(**_postgres_kwargs(DATABASE_URL)), True)


def _connect_sqlite() -> Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    raw = sqlite3.connect(DB_PATH, timeout=15.0)
    raw.row_factory = sqlite3.Row
    raw.execute("PRAGMA journal_mode=WAL")
    raw.execute("PRAGMA busy_timeout=15000")  # two server processes share this file
    return Connection(raw, False)


def connect() -> Connection:
    """Open a connection to whichever backend is configured.

    Use it as a context manager: it commits on success, rolls back on error and
    closes the connection either way.
    """
    if IS_POSTGRES:
        return _connect_postgres()
    return _connect_sqlite()
