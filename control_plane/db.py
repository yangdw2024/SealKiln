import json
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from control_plane.config import RUNTIME_DIR

DB_PATH = Path(os.environ.get("FACTORY_DB_PATH", str(RUNTIME_DIR / "factory.db")))

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS orders (
    order_id          TEXT PRIMARY KEY,
    platform          TEXT NOT NULL,
    platform_order_id TEXT NOT NULL UNIQUE,
    sku_code          TEXT NOT NULL,
    state             TEXT NOT NULL,
    version           INTEGER NOT NULL DEFAULT 1,
    spec_json         TEXT NOT NULL,
    max_cost_cents    INTEGER NOT NULL DEFAULT 300,
    spent_cost_cents  INTEGER NOT NULL DEFAULT 0,
    retry_count       INTEGER NOT NULL DEFAULT 0,
    lease_until       INTEGER DEFAULT 0,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS order_events (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id          TEXT NOT NULL REFERENCES orders(order_id),
    from_state        TEXT NOT NULL,
    to_state          TEXT NOT NULL,
    actor             TEXT NOT NULL,
    payload_json      TEXT,
    created_at        INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS delivery_tokens (
    token_id            TEXT PRIMARY KEY,
    order_id            TEXT NOT NULL REFERENCES orders(order_id),
    stage               TEXT NOT NULL,
    pickup_code_hash    TEXT NOT NULL,
    preview_rel_path    TEXT NOT NULL,
    artifact_rel_path   TEXT NOT NULL,
    artifact_sha256     TEXT NOT NULL,
    downloads_remaining INTEGER NOT NULL DEFAULT 3,
    expires_at          INTEGER NOT NULL,
    revoked             INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS delivery_audit_logs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id            TEXT NOT NULL,
    token_id            TEXT NOT NULL,
    client_ip           TEXT NOT NULL,
    user_agent          TEXT,
    bytes_sent          INTEGER NOT NULL,
    artifact_sha256     TEXT NOT NULL,
    downloaded_at       INTEGER NOT NULL
);
"""


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with get_conn() as conn:
        conn.executescript(SCHEMA_SQL)


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA foreign_keys = ON;")
        yield conn
    finally:
        conn.close()


def transition_state(conn: sqlite3.Connection, order_id: str, from_state: str, to_state: str, expected_version: int, actor: str = 'worker', payload: dict | None = None, extra_updates: dict | None = None) -> bool:
    now = int(time.time())
    set_clauses = ['state = ?', 'version = version + 1', 'updated_at = ?']
    params: list = [to_state, now]
    if extra_updates:
        for col, val in extra_updates.items():
            set_clauses.append(f'{col} = ?')
            params.append(val)
    params.extend([order_id, from_state, expected_version])
    conn.execute('BEGIN IMMEDIATE')
    try:
        sql = 'UPDATE orders SET ' + ', '.join(set_clauses) + ' WHERE order_id = ? AND state = ? AND version = ?'
        cur = conn.execute(sql, params)
        if cur.rowcount != 1:
            conn.execute('ROLLBACK')
            return False
        conn.execute('INSERT INTO order_events (order_id, from_state, to_state, actor, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?)', (order_id, from_state, to_state, actor, json.dumps(payload or {}, ensure_ascii=False), now))
        conn.execute('COMMIT')
        return True
    except Exception:
        conn.execute('ROLLBACK')
        raise
