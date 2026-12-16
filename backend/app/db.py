"""SQLite database access layer with strict read-only evidence & concurrent WAL state."""

from __future__ import annotations

import asyncio
import random
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, TypeVar

from .config import Settings

T = TypeVar("T")

_write_lock: asyncio.Lock | None = None
_write_lock_loop_id: int | None = None


def _get_write_lock() -> asyncio.Lock:
    """Return an asyncio.Lock bound to the active event loop."""
    global _write_lock, _write_lock_loop_id
    loop = asyncio.get_running_loop()
    loop_id = id(loop)
    if _write_lock is None or _write_lock_loop_id != loop_id:
        _write_lock = asyncio.Lock()
        _write_lock_loop_id = loop_id
    return _write_lock


def open_evidence_readonly(evidence_path: Path) -> sqlite3.Connection:
    """Open evidence.db strictly read-only with immutable optimization."""
    resolved = evidence_path.resolve()
    uri = f"{resolved.as_uri()}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def open_state_connection(state_path: Path) -> sqlite3.Connection:
    """Open state.db with WAL mode and busy timeout configured."""
    state_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        str(state_path),
        timeout=5.0,
        isolation_level=None,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_state_db(settings: Settings) -> None:
    """Initialize mutable per-session state tables in WAL mode."""
    conn = open_state_connection(settings.state_db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_hash TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                current_stage INTEGER NOT NULL DEFAULT 1,
                solved_stages_json TEXT NOT NULL DEFAULT '[]',
                completed_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS stage_submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_hash TEXT NOT NULL,
                stage INTEGER NOT NULL,
                submitted_at INTEGER NOT NULL,
                passed INTEGER NOT NULL,
                FOREIGN KEY (session_hash) REFERENCES sessions(session_hash) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_submissions_session_time
                ON stage_submissions(session_hash, submitted_at);

            CREATE TABLE IF NOT EXISTS verify_rate_state (
                session_hash TEXT PRIMARY KEY,
                failed_streak INTEGER NOT NULL DEFAULT 0,
                window_start INTEGER NOT NULL DEFAULT 0,
                window_count INTEGER NOT NULL DEFAULT 0,
                cooldown_until INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (session_hash) REFERENCES sessions(session_hash) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS used_cursors (
                cursor_id TEXT PRIMARY KEY,
                session_hash TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY (session_hash) REFERENCES sessions(session_hash) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_used_cursors_exp
                ON used_cursors(expires_at);

            CREATE TABLE IF NOT EXISTS evidence_rate_state (
                session_hash TEXT PRIMARY KEY,
                window_start INTEGER NOT NULL DEFAULT 0,
                req_count INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (session_hash) REFERENCES sessions(session_hash) ON DELETE CASCADE
            );
            """
        )
    finally:
        conn.close()


@contextmanager
def readonly_evidence_cursor(settings: Settings) -> Iterator[sqlite3.Cursor]:
    """Context manager yielding a read-only cursor on evidence.db."""
    conn = open_evidence_readonly(settings.evidence_db_path)
    try:
        yield conn.cursor()
    finally:
        conn.close()


def execute_state_read(settings: Settings, fn: Callable[[sqlite3.Connection], T]) -> T:
    """Execute a short read-only operation against state.db."""
    conn = open_state_connection(settings.state_db_path)
    try:
        return fn(conn)
    finally:
        conn.close()


async def execute_state_write(
    settings: Settings,
    fn: Callable[[sqlite3.Connection], T],
    max_retries: int = 4,
) -> T:
    """Serialize state.db writes with an async lock and bounded jittered retries."""
    lock = _get_write_lock()
    async with lock:
        last_exc: Exception | None = None
        for attempt in range(max_retries):
            conn = open_state_connection(settings.state_db_path)
            try:
                conn.execute("BEGIN IMMEDIATE;")
                result = fn(conn)
                conn.execute("COMMIT;")
                return result
            except sqlite3.OperationalError as exc:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and attempt < max_retries - 1:
                    last_exc = exc
                    await asyncio.sleep(0.015 * (2**attempt) + random.uniform(0.002, 0.015))
                    continue
                raise
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()
        if last_exc:
            raise last_exc
        raise RuntimeError("State write failed unexpectedly")


def now_epoch() -> int:
    return int(time.time())


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None
