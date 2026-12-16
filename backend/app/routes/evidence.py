"""Session-bound forensic evidence query routes with single-use cursors, pacing, and binary artifacts."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse

from ..config import Settings, get_settings, load_or_create_instance_secret
from ..db import execute_state_write, readonly_evidence_cursor
from ..session_auth import (
    compute_filter_hash,
    consume_cursor_and_check_pace,
    issue_next_cursor,
    require_workbench_session,
)

router = APIRouter(prefix="/api/evidence", tags=["evidence"])

_ARTIFACT_CATALOG: dict[str, dict[str, str]] = {
    "aether-audit-sync.zip": {
        "filename": "aether-audit-sync.zip",
        "media_type": "application/zip",
        "description": "Captured Lambda deployment package for aether-health-probe-v2 (Stage 4/5 investigation).",
    },
    "ct-archive-2026-11.gz": {
        "filename": "ct-archive-2026-11.gz",
        "media_type": "application/gzip",
        "description": "Gzipped cold-rotated CloudTrail & DR egress telemetry archive (02:10Z-03:15Z).",
    },
}


def _clean_param(val: str | None) -> str | None:
    if val is None:
        return None
    if "\x00" in val or any(ord(ch) < 32 and ch not in ("\t",) for ch in val):
        raise HTTPException(status_code=400, detail="Invalid control character in query parameter.")
    stripped = val.strip()
    return stripped if stripped else None


def _escape_like(val: str) -> str:
    escaped = val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@router.get("/summary")
def get_evidence_summary(
    _: str = Depends(require_workbench_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Return high-level dataset counts and investigation window."""
    with readonly_evidence_cursor(settings) as cur:
        audit_count = cur.execute("SELECT COUNT(*) FROM cloud_audit_events").fetchone()[0]
        storage_count = cur.execute("SELECT COUNT(*) FROM storage_access_logs").fetchone()[0]
        identity_count = cur.execute("SELECT COUNT(*) FROM iam_identities").fetchone()[0]
        policy_count = cur.execute("SELECT COUNT(*) FROM iam_policies").fetchone()[0]
        resource_count = cur.execute("SELECT COUNT(*) FROM cloud_resources").fetchone()[0]
        snapshot_count = cur.execute("SELECT COUNT(*) FROM config_snapshots").fetchone()[0]
        bounds = cur.execute(
            "SELECT MIN(event_time) AS earliest, MAX(event_time) AS latest FROM cloud_audit_events"
        ).fetchone()

    return {
        "company": "AETHER SYSTEMS",
        "account_id": "492018473920",
        "primary_region": "us-east-1",
        "counts": {
            "audit_events": audit_count,
            "storage_logs": storage_count,
            "iam_identities": identity_count,
            "iam_policies": policy_count,
            "cloud_resources": resource_count,
            "config_snapshots": snapshot_count,
        },
        "window": {
            "earliest": bounds["earliest"],
            "latest": bounds["latest"],
        },
    }


@router.get("/audit-events")
async def list_audit_events(
    q: str | None = Query(default=None, max_length=128),
    event_name: str | None = Query(default=None, max_length=80),
    event_source: str | None = Query(default=None, max_length=80),
    principal_name: str | None = Query(default=None, max_length=80),
    access_key_id: str | None = Query(default=None, max_length=64),
    source_ip: str | None = Query(default=None, max_length=64),
    error_only: bool = Query(default=False),
    start_time: str | None = Query(default=None, max_length=32),
    end_time: str | None = Query(default=None, max_length=32),
    cursor: str | None = Query(default=None, max_length=512),
    page_size: int = Query(default=20, ge=1, le=20),
    session_hash: str = Depends(require_workbench_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Query CloudTrail events using SIEM filters and single-use signed cursors."""
    q_clean = _clean_param(q)
    ev_clean = _clean_param(event_name)
    src_clean = _clean_param(event_source)
    princ_clean = _clean_param(principal_name)
    key_clean = _clean_param(access_key_id)
    ip_clean = _clean_param(source_ip)
    start_clean = _clean_param(start_time)
    end_clean = _clean_param(end_time)

    filter_hash = compute_filter_hash(
        {
            "ep": "audit",
            "q": q_clean,
            "ev": ev_clean,
            "src": src_clean,
            "p": princ_clean,
            "k": key_clean,
            "ip": ip_clean,
            "err": error_only,
            "st": start_clean,
            "et": end_clean,
        }
    )

    instance_secret = load_or_create_instance_secret(settings)
    after_time, after_id = await execute_state_write(
        settings,
        lambda conn: consume_cursor_and_check_pace(
            conn=conn,
            settings=settings,
            instance_secret=instance_secret,
            session_hash=session_hash,
            cursor_token=cursor,
            filter_hash=filter_hash,
        ),
    )

    base_clauses: list[str] = []
    base_params: list[Any] = []

    if q_clean:
        like = _escape_like(q_clean)
        base_clauses.append(
            "(event_name LIKE ? ESCAPE '\\' OR principal_name LIKE ? ESCAPE '\\' OR access_key_id LIKE ? ESCAPE '\\' OR source_ip LIKE ? ESCAPE '\\' OR resource_arn LIKE ? ESCAPE '\\' OR request_parameters_json LIKE ? ESCAPE '\\' OR response_elements_json LIKE ? ESCAPE '\\')"
        )
        base_params.extend([like] * 7)
    if ev_clean:
        base_clauses.append("event_name LIKE ? ESCAPE '\\'")
        base_params.append(_escape_like(ev_clean))
    if src_clean:
        base_clauses.append("event_source = ?")
        base_params.append(src_clean)
    if princ_clean:
        base_clauses.append("principal_name = ?")
        base_params.append(princ_clean)
    if key_clean:
        base_clauses.append("access_key_id = ?")
        base_params.append(key_clean)
    if ip_clean:
        base_clauses.append("source_ip = ?")
        base_params.append(ip_clean)
    if error_only:
        base_clauses.append("error_code IS NOT NULL")
    if start_clean:
        base_clauses.append("event_time >= ?")
        base_params.append(start_clean)
    if end_clean:
        base_clauses.append("event_time <= ?")
        base_params.append(end_clean)

    count_where = f"WHERE {' AND '.join(base_clauses)}" if base_clauses else ""
    page_clauses = list(base_clauses)
    page_params = list(base_params)
    if after_time and after_id:
        page_clauses.append("(event_time > ? OR (event_time = ? AND event_id > ?))")
        page_params.extend([after_time, after_time, after_id])
    page_where = f"WHERE {' AND '.join(page_clauses)}" if page_clauses else ""

    limit = min(page_size, settings.max_page_size)
    with readonly_evidence_cursor(settings) as cur:
        total = cur.execute(
            f"SELECT COUNT(*) FROM cloud_audit_events {count_where}",
            base_params,
        ).fetchone()[0]
        rows = cur.execute(
            f"""
            SELECT event_id, event_time, event_source, event_name, aws_region,
                   principal_name, principal_type, access_key_id, source_ip,
                   user_agent, resource_arn, error_code,
                   request_parameters_json, response_elements_json
            FROM cloud_audit_events
            {page_where}
            ORDER BY event_time ASC, event_id ASC
            LIMIT ?
            """,
            [*page_params, limit + 1],
        ).fetchall()

    has_more = len(rows) > limit
    rows = rows[:limit]
    next_cursor = (
        issue_next_cursor(
            instance_secret=instance_secret,
            session_hash=session_hash,
            after_time=rows[-1]["event_time"],
            after_id=rows[-1]["event_id"],
            filter_hash=filter_hash,
            ttl_seconds=settings.cursor_ttl_seconds,
        )
        if has_more and rows
        else None
    )

    items = [
        {
            "event_id": r["event_id"],
            "event_time": r["event_time"],
            "event_source": r["event_source"],
            "event_name": r["event_name"],
            "aws_region": r["aws_region"],
            "principal_name": r["principal_name"],
            "principal_type": r["principal_type"],
            "access_key_id": r["access_key_id"],
            "source_ip": r["source_ip"],
            "user_agent": r["user_agent"],
            "resource_arn": r["resource_arn"],
            "error_code": r["error_code"],
            "request_parameters": json.loads(r["request_parameters_json"]),
            "response_elements": json.loads(r["response_elements_json"]),
        }
        for r in rows
    ]
    return {"total": total, "page_size": limit, "has_more": has_more, "next_cursor": next_cursor, "items": items}


@router.get("/storage-logs")
async def list_storage_logs(
    q: str | None = Query(default=None, max_length=128),
    bucket_name: str | None = Query(default=None, max_length=80),
    operation: str | None = Query(default=None, max_length=40),
    principal_name: str | None = Query(default=None, max_length=80),
    remote_ip: str | None = Query(default=None, max_length=64),
    start_time: str | None = Query(default=None, max_length=32),
    end_time: str | None = Query(default=None, max_length=32),
    cursor: str | None = Query(default=None, max_length=512),
    page_size: int = Query(default=20, ge=1, le=20),
    session_hash: str = Depends(require_workbench_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Query S3/object storage access logs using SIEM filters and single-use cursors."""
    q_clean = _clean_param(q)
    bkt_clean = _clean_param(bucket_name)
    op_clean = _clean_param(operation)
    princ_clean = _clean_param(principal_name)
    ip_clean = _clean_param(remote_ip)
    start_clean = _clean_param(start_time)
    end_clean = _clean_param(end_time)

    filter_hash = compute_filter_hash(
        {
            "ep": "storage",
            "q": q_clean,
            "b": bkt_clean,
            "op": op_clean,
            "p": princ_clean,
            "ip": ip_clean,
            "st": start_clean,
            "et": end_clean,
        }
    )

    instance_secret = load_or_create_instance_secret(settings)
    after_time, after_id = await execute_state_write(
        settings,
        lambda conn: consume_cursor_and_check_pace(
            conn=conn,
            settings=settings,
            instance_secret=instance_secret,
            session_hash=session_hash,
            cursor_token=cursor,
            filter_hash=filter_hash,
        ),
    )

    base_clauses: list[str] = []
    base_params: list[Any] = []

    if q_clean:
        like = _escape_like(q_clean)
        base_clauses.append(
            "(bucket_name LIKE ? ESCAPE '\\' OR object_key LIKE ? ESCAPE '\\' OR principal_name LIKE ? ESCAPE '\\' OR remote_ip LIKE ? ESCAPE '\\' OR request_id LIKE ? ESCAPE '\\' OR metadata_json LIKE ? ESCAPE '\\')"
        )
        base_params.extend([like] * 6)
    if bkt_clean:
        base_clauses.append("bucket_name = ?")
        base_params.append(bkt_clean)
    if op_clean:
        base_clauses.append("operation = ?")
        base_params.append(op_clean)
    if princ_clean:
        base_clauses.append("principal_name = ?")
        base_params.append(princ_clean)
    if ip_clean:
        base_clauses.append("remote_ip = ?")
        base_params.append(ip_clean)
    if start_clean:
        base_clauses.append("event_time >= ?")
        base_params.append(start_clean)
    if end_clean:
        base_clauses.append("event_time <= ?")
        base_params.append(end_clean)

    count_where = f"WHERE {' AND '.join(base_clauses)}" if base_clauses else ""
    page_clauses = list(base_clauses)
    page_params = list(base_params)
    if after_time and after_id:
        page_clauses.append("(event_time > ? OR (event_time = ? AND log_id > ?))")
        page_params.extend([after_time, after_time, after_id])
    page_where = f"WHERE {' AND '.join(page_clauses)}" if page_clauses else ""

    limit = min(page_size, settings.max_page_size)
    with readonly_evidence_cursor(settings) as cur:
        total = cur.execute(
            f"SELECT COUNT(*) FROM storage_access_logs {count_where}",
            base_params,
        ).fetchone()[0]
        rows = cur.execute(
            f"""
            SELECT log_id, event_time, bucket_name, operation, object_key,
                   principal_name, remote_ip, status_code, bytes_transferred,
                   user_agent, request_id, metadata_json
            FROM storage_access_logs
            {page_where}
            ORDER BY event_time ASC, log_id ASC
            LIMIT ?
            """,
            [*page_params, limit + 1],
        ).fetchall()

    has_more = len(rows) > limit
    rows = rows[:limit]
    next_cursor = (
        issue_next_cursor(
            instance_secret=instance_secret,
            session_hash=session_hash,
            after_time=rows[-1]["event_time"],
            after_id=rows[-1]["log_id"],
            filter_hash=filter_hash,
            ttl_seconds=settings.cursor_ttl_seconds,
        )
        if has_more and rows
        else None
    )

    items = [
        {
            "log_id": r["log_id"],
            "event_time": r["event_time"],
            "bucket_name": r["bucket_name"],
            "operation": r["operation"],
            "object_key": r["object_key"],
            "principal_name": r["principal_name"],
            "remote_ip": r["remote_ip"],
            "status_code": r["status_code"],
            "bytes_transferred": r["bytes_transferred"],
            "user_agent": r["user_agent"],
            "request_id": r["request_id"],
            "metadata": json.loads(r["metadata_json"]),
        }
        for r in rows
    ]
    return {"total": total, "page_size": limit, "has_more": has_more, "next_cursor": next_cursor, "items": items}


@router.get("/resources")
def list_resources(
    resource_type: str | None = Query(default=None, max_length=64),
    _: str = Depends(require_workbench_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """List simulated cloud resources (buckets, KMS keys, secrets, compute workloads)."""
    with readonly_evidence_cursor(settings) as cur:
        if resource_type:
            rows = cur.execute(
                "SELECT * FROM cloud_resources WHERE resource_type = ? ORDER BY resource_id ASC",
                (resource_type.strip(),),
            ).fetchall()
        else:
            rows = cur.execute("SELECT * FROM cloud_resources ORDER BY resource_type ASC, resource_id ASC").fetchall()

    return {
        "items": [
            {
                "resource_id": r["resource_id"],
                "resource_type": r["resource_type"],
                "region": r["region"],
                "classification": r["classification"],
                "owner_team": r["owner_team"],
                "kms_key_id": r["kms_key_id"],
                "metadata": json.loads(r["metadata_json"]),
            }
            for r in rows
        ]
    }


@router.get("/snapshots")
def list_snapshots(
    resource_id: str | None = Query(default=None, max_length=100),
    resource_type: str | None = Query(default=None, max_length=64),
    _: str = Depends(require_workbench_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """List historical configuration snapshots ordered chronologically."""
    clauses: list[str] = []
    params: list[Any] = []
    if resource_id:
        clauses.append("resource_id = ?")
        params.append(resource_id.strip())
    if resource_type:
        clauses.append("resource_type = ?")
        params.append(resource_type.strip())
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with readonly_evidence_cursor(settings) as cur:
        rows = cur.execute(
            f"SELECT * FROM config_snapshots {where_sql} ORDER BY captured_at ASC",
            params,
        ).fetchall()

    return {
        "items": [
            {
                "snapshot_id": r["snapshot_id"],
                "resource_type": r["resource_type"],
                "resource_id": r["resource_id"],
                "captured_at": r["captured_at"],
                "changed_by": r["changed_by"],
                "summary": r["summary"],
                "config": json.loads(r["config_json"]),
                "diff_note": r["diff_note"],
            }
            for r in rows
        ]
    }


@router.get("/artifacts")
def list_artifacts(
    _: str = Depends(require_workbench_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """List captured multi-format forensic artifact bundles."""
    items: list[dict[str, Any]] = []
    for name, meta in _ARTIFACT_CATALOG.items():
        path = settings.artifacts_dir / name
        if path.is_file():
            items.append(
                {
                    "name": name,
                    "media_type": meta["media_type"],
                    "description": meta["description"],
                    "size_bytes": path.stat().st_size,
                    "download_url": f"/api/evidence/artifacts/{name}",
                }
            )
    return {"items": items}


@router.get("/artifacts/{artifact_name}")
def download_artifact(
    artifact_name: str,
    _: str = Depends(require_workbench_session),
    settings: Settings = Depends(get_settings),
) -> FileResponse:
    """Download an allowlisted forensic artifact bundle."""
    meta = _ARTIFACT_CATALOG.get(artifact_name)
    if meta is None:
        raise HTTPException(status_code=404, detail="Forensic artifact not found.")
    path = (settings.artifacts_dir / meta["filename"]).resolve()
    if not path.is_file() or path.parent != settings.artifacts_dir.resolve():
        raise HTTPException(status_code=404, detail="Forensic artifact unavailable.")
    return FileResponse(
        path=str(path),
        media_type=meta["media_type"],
        filename=meta["filename"],
    )
