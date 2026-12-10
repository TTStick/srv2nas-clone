from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterator

from config import DB_PATH
from utils import utc_now_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 22,
    username TEXT NOT NULL,
    auth_type TEXT NOT NULL DEFAULT 'key',
    password_enc TEXT,
    private_key_file TEXT,
    public_key TEXT,
    key_fingerprint TEXT,
    key_source TEXT,
    key_updated_at TEXT,
    host_keys TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE RESTRICT,
    sources TEXT NOT NULL,
    pre_command TEXT NOT NULL DEFAULT '',
    local_subdir TEXT NOT NULL,
    schedule_type TEXT NOT NULL DEFAULT 'daily',
    schedule_time TEXT NOT NULL DEFAULT '03:30',
    schedule_weekdays TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    retention INTEGER NOT NULL DEFAULT 7,
    excludes TEXT NOT NULL DEFAULT '',
    bwlimit_kb INTEGER NOT NULL DEFAULT 0,
    compress INTEGER NOT NULL DEFAULT 0,
    catch_up INTEGER NOT NULL DEFAULT 1,
    last_status TEXT,
    last_run_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER REFERENCES jobs(id) ON DELETE SET NULL,
    job_name TEXT NOT NULL,
    trigger TEXT NOT NULL,
    status TEXT NOT NULL,
    scheduled_for TEXT,
    started_at TEXT,
    finished_at TEXT,
    snapshot_path TEXT,
    log_path TEXT,
    size_bytes INTEGER,
    error TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_job_created ON runs(job_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_runs_status ON runs(status);
CREATE INDEX IF NOT EXISTS idx_jobs_server ON jobs(server_id);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


@contextmanager
def db() -> Iterator[sqlite3.Connection]:
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _migrate(conn: sqlite3.Connection) -> None:
    """Apply additive migrations for databases created by older versions."""
    server_columns = {row["name"] for row in conn.execute("PRAGMA table_info(servers)")}
    server_additions = {
        "key_source": "TEXT",
        "key_updated_at": "TEXT",
    }
    for name, definition in server_additions.items():
        if name not in server_columns:
            conn.execute(f"ALTER TABLE servers ADD COLUMN {name} {definition}")

    job_columns = {row["name"] for row in conn.execute("PRAGMA table_info(jobs)")}
    job_additions = {
        "excludes": "TEXT NOT NULL DEFAULT ''",
        "bwlimit_kb": "INTEGER NOT NULL DEFAULT 0",
        "compress": "INTEGER NOT NULL DEFAULT 0",
        "catch_up": "INTEGER NOT NULL DEFAULT 1",
    }
    for name, definition in job_additions.items():
        if name not in job_columns:
            conn.execute(f"ALTER TABLE jobs ADD COLUMN {name} {definition}")


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with db() as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        _migrate(conn)
    try:
        DB_PATH.chmod(0o600)
    except OSError:
        pass


def recover_interrupted_runs() -> None:
    now = utc_now_iso()
    with db() as conn:
        conn.execute(
            """UPDATE runs
               SET status = 'failed', finished_at = ?, error = ?
               WHERE status IN ('queued', 'running')""",
            (now, "备份服务重启，任务被中断"),
        )


def fetchone(query: str, params: tuple = ()) -> sqlite3.Row | None:
    with db() as conn:
        return conn.execute(query, params).fetchone()


def fetchall(query: str, params: tuple = ()) -> list[sqlite3.Row]:
    with db() as conn:
        return conn.execute(query, params).fetchall()


def execute(query: str, params: tuple = ()) -> int:
    with db() as conn:
        cursor = conn.execute(query, params)
        return cursor.lastrowid


def get_setting(key: str, default: str | None = None) -> str | None:
    row = fetchone("SELECT value FROM meta WHERE key = ?", (key,))
    return row["value"] if row is not None else default


def set_setting(key: str, value: str) -> None:
    with db() as conn:
        conn.execute(
            """INSERT INTO meta (key, value) VALUES (?, ?)
               ON CONFLICT(key) DO UPDATE SET value = excluded.value""",
            (key, value),
        )


def delete_setting(key: str) -> None:
    with db() as conn:
        conn.execute("DELETE FROM meta WHERE key = ?", (key,))


def touch_job(job_id: int) -> None:
    with db() as conn:
        conn.execute(
            "UPDATE jobs SET updated_at = ? WHERE id = ?",
            (utc_now_iso(), job_id),
        )
