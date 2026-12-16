"""Server-side sequential stage verification, exponential backoff, and HMAC flag engine."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import unicodedata
from typing import Any

from .config import Settings
from .db import now_epoch

STAGE_SPECS: dict[int, dict[str, Any]] = {
    1: {
        "stage": 1,
        "title": "Initial Anomaly Triage",
        "objective": "Correlate compute workloads, storage access logs, and CloudTrail events to isolate the compromised identity and anomalous STS access key.",
        "fields": [
            {"name": "compromised_identity", "label": "Compromised Workload Role / Identity"},
            {"name": "anomalous_access_key_id", "label": "Anomalous Access Key ID"},
        ],
    },
    2: {
        "stage": 2,
        "title": "Lateral Movement & Trust Drift",
        "objective": "Correlate STS AssumeRole events with historical configuration snapshots and IAM trust conditions to identify the lateral pivot role and drift snapshot.",
        "fields": [
            {"name": "intermediate_role", "label": "Assumed Intermediate Role"},
            {"name": "snapshot_id", "label": "Drifted Configuration Snapshot ID"},
        ],
    },
    3: {
        "stage": 3,
        "title": "Permission Boundary & Indirect Escalation",
        "objective": "Analyze inline policies, permission boundaries, and Lambda execution roles to determine the indirect escalation action and target execution role.",
        "fields": [
            {"name": "escalation_mechanism", "label": "IAM Escalation Action / Mechanism"},
            {"name": "target_execution_role", "label": "Passed Target Execution Role"},
        ],
    },
    4: {
        "stage": 4,
        "title": "Cross-Service Resource Pivot & Staging",
        "objective": "Trace KMS grants and Secrets Manager reads, then extract the Lambda bundle artifact (aether-audit-sync.zip) using the Stage 4 KMS alias to decode the staging bucket.",
        "fields": [
            {"name": "kms_key_id", "label": "Targeted KMS Key ID"},
            {"name": "staging_bucket", "label": "Exfiltration Staging Bucket"},
        ],
    },
    5: {
        "stage": 5,
        "title": "Configuration Tampering & Exfiltrated Artifact",
        "objective": "Inspect bucket policy snapshot diffs and decompress the cold-rotated CloudTrail archive (ct-archive-2026-11.gz) to identify the tampered snapshot ID and exfiltrated artifact SHA-256 hash.",
        "fields": [
            {"name": "tampered_snapshot_id", "label": "Tampered Bucket Snapshot ID"},
            {"name": "artifact_hash", "label": "Exfiltrated Artifact SHA-256"},
        ],
    },
    6: {
        "stage": 6,
        "title": "Full Attack Chain Attribution",
        "objective": "Synthesize the complete attack chain (initial identity, escalation role, crown-jewel secret resource, and the external egress request token recovered from ct-archive-2026-11.gz) to verify the incident and claim the flag.",
        "fields": [
            {"name": "initial_identity", "label": "Initial Compromised Identity"},
            {"name": "escalation_role", "label": "Privilege Escalation Execution Role"},
            {"name": "target_resource", "label": "Target Crown-Jewel Secret Resource"},
            {"name": "forensic_evidence_token", "label": "External Egress Request ID / Token"},
        ],
    },
}

# Precomputed SHA-256 digests of normalized canonical inputs (never plaintext answers)
_EXPECTED_DIGESTS: dict[int, dict[str, tuple[str, ...]]] = {
    1: {
        "compromised_identity": ("684d8d580f6c4319201c1b15881af02df63930e7195f6d8a8355f8f40c8da68f",),
        "anomalous_access_key_id": ("e78e2e87b90918ecd0f34740c7a25c22b42521e8e2bf871131424fbefb6d973e",),
    },
    2: {
        "intermediate_role": ("723023361349721ea2e475577fd493571bc4c475d9d4af57d600d9905f07249b",),
        "snapshot_id": ("a133f604631f1eb92158a588d47e25ba07f2b0c4d393afecc3d2fbd367c9130b",),
    },
    3: {
        "escalation_mechanism": (
            "483211e34a7ca0c103f969fc5b3b834e783c346d10b6f5e9cdc3678476d2688f",
            "03421cc92d0e40e1c0d2e832e9ad9429b6bb9976069f3ddc8793ed6a20ca7e12",
        ),
        "target_execution_role": ("faa3b53013d36ca7cf7e473a8068af523407ccf759795f35c28872cb7cc3a742",),
    },
    4: {
        "kms_key_id": ("6bad4756c7233b8d0fd69163cbd2770319ea50db3abe6b9cd19859ba01187ae5",),
        "staging_bucket": ("2f5e9a3bca35e7ded8ab66d5c2c41808dea2429ad29b569e115c40e1b08eb4aa",),
    },
    5: {
        "tampered_snapshot_id": ("62dae3d2a17681091100d6a5bfdc07772be1b617390a7b4d100326f00a77166b",),
        "artifact_hash": ("f638949e1ecbb6c36365d128003aa2a7929227367969b175f585960ad06278a9",),
    },
    6: {
        "initial_identity": ("7b7cc117572d8600f37b378a4c03de0d7a1be9f02aa9707b1b0cedceb350ee77",),
        "escalation_role": ("ad491eb5176cbd81babb362415606eb8f4cb5905b45d51155a1035cb7d49d4f8",),
        "target_resource": ("6f99d17ef4bf896b295eed8880a66568130deaedba8df3bafcd2f44f8df92c80",),
        "forensic_evidence_token": ("2871bc871ab825760b41e26aebc635120e9fcc60727218b0e79c91683a31e324",),
    },
}


def _normalize_field(field_name: str, raw_value: str) -> str:
    cleaned = unicodedata.normalize("NFKC", raw_value)
    for zw in ("\u200b", "\u200c", "\u200d", "\ufeff"):
        cleaned = cleaned.replace(zw, "")
    val = cleaned.strip()
    if field_name in (
        "compromised_identity",
        "intermediate_role",
        "target_execution_role",
        "initial_identity",
        "escalation_role",
    ):
        val = val.lower()
        if ":role/" in val:
            val = val.split(":role/")[-1]
        elif ":user/" in val:
            val = val.split(":user/")[-1]
        return val

    if field_name in ("anomalous_access_key_id", "forensic_evidence_token"):
        return val.upper()

    if field_name in ("snapshot_id", "tampered_snapshot_id", "escalation_mechanism"):
        return val.lower()

    if field_name == "kms_key_id":
        val = val.lower()
        if ":key/" in val:
            val = val.split(":key/")[-1]
        return val

    if field_name == "staging_bucket":
        val = val.lower()
        for prefix in ("arn:aws:s3:::", "s3://"):
            if val.startswith(prefix):
                val = val[len(prefix):]
        return val.split("/")[0]

    if field_name == "artifact_hash":
        val = val.lower()
        if val.startswith("sha256:"):
            val = val[len("sha256:"):]
        return val

    if field_name == "target_resource":
        val = val.lower()
        if ":secret:" in val:
            val = val.split(":secret:")[-1]
        return val

    return val.lower()


def _digest_for(stage: int, field_name: str, normalized_value: str) -> str:
    payload = f"aether:s{stage}:{field_name}:{normalized_value}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_stage_answers(stage: int, submitted: dict[str, str]) -> bool:
    """Validate all fields for a stage using constant-time digest checks."""
    expected_map = _EXPECTED_DIGESTS.get(stage)
    if not expected_map:
        return False

    all_match = True
    for field_name, allowed_digests in expected_map.items():
        raw = str(submitted.get(field_name, ""))
        norm = _normalize_field(field_name, raw)
        actual_digest = _digest_for(stage, field_name, norm)
        field_ok = False
        for candidate in allowed_digests:
            if hmac.compare_digest(actual_digest, candidate):
                field_ok = True
        if not field_ok:
            all_match = False
    return all_match


def generate_flag(settings: Settings, instance_secret: bytes, session_hash: str) -> str:
    """Generate instance-scoped or session-scoped flag strictly server-side."""
    if settings.flag_mode == "per_instance":
        if settings.challenge_flag:
            return settings.challenge_flag
        tag = hmac.new(instance_secret, b"ghost-cloud-instance", hashlib.sha256).hexdigest()[:32]
        return f"{settings.flag_prefix}{{{tag}}}"

    # Mode B: per_session
    msg = f"ghost-cloud:{session_hash}".encode("utf-8")
    tag = hmac.new(instance_secret, msg, hashlib.sha256).hexdigest()[:32]
    return f"{settings.flag_prefix}{{{tag}}}"


def process_verification_attempt(
    conn: sqlite3.Connection,
    settings: Settings,
    instance_secret: bytes,
    session_hash: str,
    stage: int,
    answers: dict[str, str],
) -> dict[str, Any]:
    """Enforce cooldown, sequential gating, and update per-session progress atomically."""
    now = now_epoch()
    sess_row = conn.execute(
        "SELECT session_hash, current_stage, solved_stages_json, completed_at FROM sessions WHERE session_hash = ?",
        (session_hash,),
    ).fetchone()
    if sess_row is None:
        return {"status": "invalid_session", "http_status": 401}

    solved_stages: list[int] = json.loads(sess_row["solved_stages_json"])
    current_stage: int = int(sess_row["current_stage"])

    if stage not in STAGE_SPECS:
        return {
            "status": "invalid_stage",
            "http_status": 400,
            "verified": False,
            "stage": stage,
            "message": "Invalid investigation stage.",
        }

    # Check per-session rate limit & exponential backoff
    rate_row = conn.execute(
        "SELECT failed_streak, window_start, window_count, cooldown_until FROM verify_rate_state WHERE session_hash = ?",
        (session_hash,),
    ).fetchone()
    if rate_row is None:
        failed_streak = 0
        window_start = now
        window_count = 0
        cooldown_until = 0
    else:
        failed_streak = int(rate_row["failed_streak"])
        window_start = int(rate_row["window_start"])
        window_count = int(rate_row["window_count"])
        cooldown_until = int(rate_row["cooldown_until"])

    if cooldown_until > now:
        retry_after = cooldown_until - now
        return {
            "status": "rate_limited",
            "http_status": 429,
            "verified": False,
            "stage": stage,
            "retry_after_seconds": retry_after,
            "message": f"Verification throttled for this session. Retry in {retry_after} seconds.",
        }

    # Sequential gating: player may re-verify already solved stage or current_stage, never skip ahead
    if stage > current_stage:
        return {
            "status": "locked",
            "http_status": 403,
            "verified": False,
            "stage": stage,
            "message": f"Stage {stage} is locked. Complete Stage {current_stage} first.",
        }

    if now - window_start > settings.verify_window_seconds:
        window_start = now
        window_count = 0
    window_count += 1

    passed = verify_stage_answers(stage, answers)
    conn.execute(
        "INSERT INTO stage_submissions (session_hash, stage, submitted_at, passed) VALUES (?, ?, ?, ?)",
        (session_hash, stage, now, 1 if passed else 0),
    )

    if passed:
        if stage not in solved_stages:
            solved_stages.append(stage)
            solved_stages.sort()
        next_stage = min(6, max(current_stage, stage + 1))
        completed_at = sess_row["completed_at"]
        if len(solved_stages) == 6 and completed_at is None:
            completed_at = now

        conn.execute(
            "UPDATE sessions SET current_stage = ?, solved_stages_json = ?, completed_at = ? WHERE session_hash = ?",
            (next_stage, json.dumps(solved_stages), completed_at, session_hash),
        )
        conn.execute(
            """
            INSERT INTO verify_rate_state (session_hash, failed_streak, window_start, window_count, cooldown_until)
            VALUES (?, 0, ?, ?, 0)
            ON CONFLICT(session_hash) DO UPDATE SET
                failed_streak = 0,
                window_start = excluded.window_start,
                window_count = excluded.window_count,
                cooldown_until = 0
            """,
            (session_hash, window_start, window_count),
        )

        flag_value: str | None = None
        if len(solved_stages) == 6 and stage == 6:
            flag_value = generate_flag(settings, instance_secret, session_hash)

        return {
            "status": "ok",
            "http_status": 200,
            "verified": True,
            "stage": stage,
            "current_stage": next_stage,
            "solved_stages": solved_stages,
            "completed": len(solved_stages) == 6,
            "flag": flag_value,
            "message": (
                "Incident verified and full attack chain confirmed."
                if len(solved_stages) == 6
                else f"Stage {stage} verified. Stage {next_stage} unlocked."
            ),
        }

    # Failed attempt: update streak and trigger exponential backoff after threshold
    failed_streak += 1
    new_cooldown = 0
    if (
        failed_streak >= settings.verify_max_attempts_before_backoff
        or window_count > settings.verify_max_attempts_before_backoff * 2
    ):
        exponent = max(0, failed_streak - settings.verify_max_attempts_before_backoff)
        backoff = min(
            settings.verify_max_backoff_seconds,
            settings.verify_base_backoff_seconds * (2**exponent),
        )
        new_cooldown = now + backoff

    conn.execute(
        """
        INSERT INTO verify_rate_state (session_hash, failed_streak, window_start, window_count, cooldown_until)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(session_hash) DO UPDATE SET
            failed_streak = excluded.failed_streak,
            window_start = excluded.window_start,
            window_count = excluded.window_count,
            cooldown_until = excluded.cooldown_until
        """,
        (session_hash, failed_streak, window_start, window_count, new_cooldown),
    )

    return {
        "status": "rejected",
        "http_status": 200,
        "verified": False,
        "stage": stage,
        "current_stage": current_stage,
        "solved_stages": solved_stages,
        "retry_after_seconds": max(0, new_cooldown - now),
        "message": "Forensic conclusion could not be corroborated against cloud evidence.",
    }
