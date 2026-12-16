"""Session-isolated investigation lifecycle, verification, and flag release routes."""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..config import (
    COMPETITION_SCOPE_NOTICE,
    Settings,
    get_settings,
    load_or_create_instance_secret,
)
from ..db import execute_state_read, execute_state_write, now_epoch
from ..session_auth import (
    derive_workbench_token,
    require_workbench_session,
    sign_session_token,
    verify_session_cookie,
)
from ..verification import STAGE_SPECS, generate_flag, process_verification_attempt

router = APIRouter(prefix="/api/investigation", tags=["investigation"])


class VerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stage: int = Field(..., ge=1, le=6)
    answers: dict[str, str] = Field(..., min_length=1, max_length=6)

    @field_validator("answers")
    @classmethod
    def _validate_answers(cls, ans: dict[str, str]) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for k, v in ans.items():
            if not isinstance(k, str) or not (1 <= len(k) <= 64) or "\x00" in k:
                raise ValueError("Invalid answer key")
            if not isinstance(v, str) or len(v) > 256 or "\x00" in v or any(ord(ch) < 32 for ch in v):
                raise ValueError("Invalid answer value")
            cleaned[k] = v
        return cleaned


def _set_session_cookie(response: Response, settings: Settings, token: str) -> None:
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        max_age=settings.session_ttl_seconds,
        httponly=True,
        samesite=settings.cookie_samesite,
        secure=settings.cookie_secure,
        path="/",
    )


def _format_status_payload(row: dict[str, Any], settings: Settings, instance_secret: bytes) -> dict[str, Any]:
    solved_stages: list[int] = json.loads(row["solved_stages_json"])
    completed = len(solved_stages) == 6
    flag_val = (
        generate_flag(settings, instance_secret, row["session_hash"])
        if completed
        else None
    )
    return {
        "session_active": True,
        "session_tag": row["session_hash"][:12],
        "workbench_token": derive_workbench_token(instance_secret, row["session_hash"]),
        "competition_scope": COMPETITION_SCOPE_NOTICE,
        "current_stage": int(row["current_stage"]),
        "solved_stages": solved_stages,
        "completed": completed,
        "flag": flag_val,
        "stages": [STAGE_SPECS[idx] for idx in range(1, 7)],
    }


@router.post("/session")
async def bootstrap_session(
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Create or resume an isolated per-player session via signed HttpOnly cookie."""
    instance_secret = load_or_create_instance_secret(settings)
    existing_hash = verify_session_cookie(instance_secret, request.cookies.get(settings.cookie_name))

    if existing_hash:
        row = execute_state_read(
            settings,
            lambda conn: (
                lambda r: dict(r) if r is not None else None
            )(
                conn.execute(
                    "SELECT session_hash, current_stage, solved_stages_json, completed_at, expires_at FROM sessions WHERE session_hash = ?",
                    (existing_hash,),
                ).fetchone()
            ),
        )
        if row is not None and int(row["expires_at"]) > now_epoch():
            return _format_status_payload(row, settings, instance_secret)

    raw_session_id = secrets.token_urlsafe(32)
    session_hash = hashlib.sha256(raw_session_id.encode("utf-8")).hexdigest()
    now = now_epoch()
    expires = now + settings.session_ttl_seconds

    def _insert(conn: Any) -> dict[str, Any]:
        conn.execute(
            """
            INSERT INTO sessions (session_hash, created_at, expires_at, current_stage, solved_stages_json)
            VALUES (?, ?, ?, 1, '[]')
            """,
            (session_hash, now, expires),
        )
        return {
            "session_hash": session_hash,
            "current_stage": 1,
            "solved_stages_json": "[]",
            "completed_at": None,
        }

    row = await execute_state_write(settings, _insert)
    signed_cookie = sign_session_token(instance_secret, raw_session_id)
    _set_session_cookie(response, settings, signed_cookie)
    return _format_status_payload(row, settings, instance_secret)


@router.get("/status")
def get_investigation_status(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Return current player's isolated milestone progress (requires valid session cookie)."""
    instance_secret = load_or_create_instance_secret(settings)
    session_hash = verify_session_cookie(instance_secret, request.cookies.get(settings.cookie_name))
    if not session_hash:
        raise HTTPException(status_code=401, detail="Active investigation session required.")

    row = execute_state_read(
        settings,
        lambda conn: (
            lambda r: dict(r) if r is not None else None
        )(
            conn.execute(
                "SELECT session_hash, current_stage, solved_stages_json, completed_at, expires_at FROM sessions WHERE session_hash = ?",
                (session_hash,),
            ).fetchone()
        ),
    )
    if row is None or int(row["expires_at"]) <= now_epoch():
        raise HTTPException(status_code=401, detail="Investigation session not found or expired.")

    return _format_status_payload(row, settings, instance_secret)


@router.post("/verify")
async def verify_stage(
    req: VerifyRequest,
    response: Response,
    session_hash: str = Depends(require_workbench_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Verify a stage submission strictly for the authenticated session."""
    instance_secret = load_or_create_instance_secret(settings)

    result = await execute_state_write(
        settings,
        lambda conn: process_verification_attempt(
            conn=conn,
            settings=settings,
            instance_secret=instance_secret,
            session_hash=session_hash,
            stage=req.stage,
            answers=req.answers,
        ),
    )

    http_status = int(result.pop("http_status", 200))
    status_code = result.pop("status", "ok")
    if status_code == "invalid_session":
        raise HTTPException(status_code=401, detail="Investigation session not found.")
    if http_status == 429:
        response.status_code = 429
        response.headers["Retry-After"] = str(result.get("retry_after_seconds", 15))
    elif http_status != 200:
        response.status_code = http_status
    return result


@router.post("/reset")
async def reset_session(
    session_hash: str = Depends(require_workbench_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Reset progress strictly for the requesting player's session."""
    instance_secret = load_or_create_instance_secret(settings)

    def _reset(conn: Any) -> dict[str, Any] | None:
        exists = conn.execute(
            "SELECT session_hash FROM sessions WHERE session_hash = ?",
            (session_hash,),
        ).fetchone()
        if exists is None:
            return None
        conn.execute(
            "UPDATE sessions SET current_stage = 1, solved_stages_json = '[]', completed_at = NULL WHERE session_hash = ?",
            (session_hash,),
        )
        conn.execute("DELETE FROM stage_submissions WHERE session_hash = ?", (session_hash,))
        now = now_epoch()
        conn.execute(
            "DELETE FROM verify_rate_state WHERE session_hash = ? AND cooldown_until <= ?",
            (session_hash, now),
        )
        return {
            "session_hash": session_hash,
            "current_stage": 1,
            "solved_stages_json": "[]",
            "completed_at": None,
        }

    row = await execute_state_write(settings, _reset)
    if row is None:
        raise HTTPException(status_code=401, detail="Investigation session not found.")

    payload = _format_status_payload(row, settings, instance_secret)
    payload["reset"] = True
    return payload
