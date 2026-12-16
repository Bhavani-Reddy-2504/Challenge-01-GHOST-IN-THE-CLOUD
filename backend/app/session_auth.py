"""Session cookie verification, X-Workbench-Token proof validation, pacing, and single-use cursors."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
from typing import Any

from fastapi import Depends, HTTPException, Request

from .config import Settings, get_settings, load_or_create_instance_secret
from .db import execute_state_read, now_epoch

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{20,128}$")
_SIG_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_WB_TOKEN_RE = re.compile(r"^[0-9a-f]{32}\.[0-9a-f]{24}$")


def sign_session_token(instance_secret: bytes, session_id: str) -> str:
    sig = hmac.new(instance_secret, f"sid:{session_id}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{session_id}.{sig}"


def verify_session_cookie(instance_secret: bytes, raw_cookie: str | None) -> str | None:
    if not raw_cookie or len(raw_cookie) > 200 or "." not in raw_cookie:
        return None
    session_id, provided_sig = raw_cookie.rsplit(".", 1)
    if not _SESSION_ID_RE.match(session_id) or not _SIG_HEX_RE.match(provided_sig):
        return None
    expected_sig = hmac.new(instance_secret, f"sid:{session_id}".encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        return None
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()


def derive_workbench_token(instance_secret: bytes, session_hash: str) -> str:
    return hmac.new(instance_secret, f"wb:{session_hash}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def expected_client_proof(workbench_token: str) -> str:
    return hashlib.sha256(f"{workbench_token}|aether-ui-v1".encode("utf-8")).hexdigest()[:24]


def require_workbench_session(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> str:
    """Enforce signed HttpOnly session cookie + session-bound X-Workbench-Token header."""
    instance_secret = load_or_create_instance_secret(settings)
    session_hash = verify_session_cookie(instance_secret, request.cookies.get(settings.cookie_name))
    if not session_hash:
        raise HTTPException(status_code=401, detail="Active investigation session required.")

    row = execute_state_read(
        settings,
        lambda conn: conn.execute(
            "SELECT expires_at FROM sessions WHERE session_hash = ?",
            (session_hash,),
        ).fetchone(),
    )
    if row is None or int(row["expires_at"]) <= now_epoch():
        raise HTTPException(status_code=401, detail="Investigation session not found or expired.")

    header_val = request.headers.get("X-Workbench-Token", "").strip()
    if not _WB_TOKEN_RE.match(header_val):
        raise HTTPException(status_code=403, detail="Missing or malformed X-Workbench-Token.")

    provided_token, provided_proof = header_val.split(".", 1)
    expected_token = derive_workbench_token(instance_secret, session_hash)
    if not hmac.compare_digest(provided_token, expected_token):
        raise HTTPException(status_code=403, detail="Invalid X-Workbench-Token for active session.")

    if not hmac.compare_digest(provided_proof, expected_client_proof(expected_token)):
        raise HTTPException(status_code=403, detail="Invalid workbench client proof.")

    return session_hash


def compute_filter_hash(params: dict[str, Any]) -> str:
    canonical = json.dumps(params, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def issue_next_cursor(
    instance_secret: bytes,
    session_hash: str,
    after_time: str,
    after_id: str,
    filter_hash: str,
    ttl_seconds: int,
) -> str:
    payload = {
        "cid": secrets.token_hex(8),
        "sid": session_hash[:16],
        "t": after_time,
        "id": after_id,
        "fh": filter_hash,
        "exp": now_epoch() + ttl_seconds,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(instance_secret, f"cur:{b64}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"{b64}.{sig}"


def consume_cursor_and_check_pace(
    conn: sqlite3.Connection,
    settings: Settings,
    instance_secret: bytes,
    session_hash: str,
    cursor_token: str | None,
    filter_hash: str,
) -> tuple[str | None, str | None]:
    """Enforce per-session SIEM pacing and single-use signed cursor consumption."""
    now = now_epoch()

    # 1. Per-session pacing guard (prevents tight bulk-scraping loops)
    pace_row = conn.execute(
        "SELECT window_start, req_count FROM evidence_rate_state WHERE session_hash = ?",
        (session_hash,),
    ).fetchone()
    if pace_row is None:
        win_start = now
        req_count = 0
    else:
        win_start = int(pace_row["window_start"])
        req_count = int(pace_row["req_count"])

    if now - win_start >= settings.evidence_pace_window_seconds:
        win_start = now
        req_count = 0

    if req_count >= settings.evidence_pace_max_requests:
        retry_after = max(1, settings.evidence_pace_window_seconds - (now - win_start))
        raise HTTPException(
            status_code=429,
            detail=f"SIEM query pacing limit reached. Refine filters or retry in {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )

    conn.execute(
        """
        INSERT INTO evidence_rate_state (session_hash, window_start, req_count)
        VALUES (?, ?, ?)
        ON CONFLICT(session_hash) DO UPDATE SET
            window_start = excluded.window_start,
            req_count = excluded.req_count
        """,
        (session_hash, win_start, req_count + 1),
    )

    if not cursor_token:
        return None, None

    if len(cursor_token) > 512 or "." not in cursor_token:
        raise HTTPException(status_code=400, detail="Invalid cursor token.")

    b64, sig = cursor_token.rsplit(".", 1)
    expected_sig = hmac.new(instance_secret, f"cur:{b64}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=400, detail="Invalid cursor signature.")

    try:
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Malformed cursor payload.") from exc

    if (
        payload.get("sid") != session_hash[:16]
        or payload.get("fh") != filter_hash
        or int(payload.get("exp", 0)) < now
    ):
        raise HTTPException(status_code=400, detail="Expired, mismatched, or unauthorized cursor.")

    cursor_id = str(payload.get("cid", ""))
    if not cursor_id:
        raise HTTPException(status_code=400, detail="Malformed cursor ID.")

    conn.execute("DELETE FROM used_cursors WHERE expires_at < ?", (now,))
    try:
        conn.execute(
            "INSERT INTO used_cursors (cursor_id, session_hash, expires_at) VALUES (?, ?, ?)",
            (cursor_id, session_hash, int(payload["exp"])),
        )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=403,
            detail="Cursor token already consumed (single-use).",
        ) from exc

    return str(payload["t"]), str(payload["id"])
