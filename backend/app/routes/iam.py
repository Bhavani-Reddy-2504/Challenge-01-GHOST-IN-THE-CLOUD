"""Read-only IAM directory, policy inspection, topology, and simulation routes."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..config import Settings, get_settings
from ..db import open_evidence_readonly, readonly_evidence_cursor
from ..iam_engine import simulate_access
from ..session_auth import require_workbench_session

router = APIRouter(prefix="/api/iam", tags=["iam"], dependencies=[Depends(require_workbench_session)])


class SimulateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    principal_name: str = Field(..., min_length=1, max_length=80)
    action: str = Field(..., min_length=1, max_length=80)
    resource: str = Field(..., min_length=1, max_length=256)
    context: dict[str, str | int | float | bool | None] = Field(default_factory=dict)

    @field_validator("principal_name", "action", "resource")
    @classmethod
    def _reject_control_chars(cls, v: str) -> str:
        if "\x00" in v or any(ord(ch) < 32 for ch in v):
            raise ValueError("Invalid control character")
        stripped = v.strip()
        if not stripped:
            raise ValueError("Empty parameter")
        return stripped

    @field_validator("context")
    @classmethod
    def _validate_context(
        cls, ctx: dict[str, str | int | float | bool | None]
    ) -> dict[str, str | int | float | bool | None]:
        if len(ctx) > 20:
            raise ValueError("Too many context keys")
        cleaned: dict[str, str | int | float | bool | None] = {}
        for k, val in ctx.items():
            if not isinstance(k, str) or not (1 <= len(k) <= 64) or "\x00" in k:
                raise ValueError("Invalid context key")
            if isinstance(val, str):
                if len(val) > 256 or "\x00" in val or any(ord(ch) < 32 for ch in val):
                    raise ValueError("Invalid context value")
            cleaned[k] = val
        return cleaned


@router.get("/identities")
def list_identities(
    principal_type: str | None = Query(default=None, max_length=40),
    q: str | None = Query(default=None, max_length=80),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """List simulated IAM users, roles, and service accounts."""
    clauses: list[str] = []
    params: list[Any] = []
    if principal_type:
        clauses.append("principal_type = ?")
        params.append(principal_type.strip())
    if q:
        q_s = q.strip()
        if "\x00" in q_s or any(ord(ch) < 32 for ch in q_s):
            raise HTTPException(status_code=400, detail="Invalid search parameter.")
        escaped = q_s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{escaped}%"
        clauses.append("(principal_name LIKE ? ESCAPE '\\' OR notes LIKE ? ESCAPE '\\' OR tags_json LIKE ? ESCAPE '\\')")
        params.extend([like, like, like])
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with readonly_evidence_cursor(settings) as cur:
        rows = cur.execute(
            f"SELECT * FROM iam_identities {where_sql} ORDER BY principal_type ASC, principal_name ASC",
            params,
        ).fetchall()

    return {
        "items": [
            {
                "principal_name": r["principal_name"],
                "principal_type": r["principal_type"],
                "arn": r["arn"],
                "access_key_prefix": r["access_key_prefix"],
                "status": r["status"],
                "tags": json.loads(r["tags_json"]),
                "permission_boundary": r["permission_boundary"],
                "attached_policies": json.loads(r["attached_policies_json"]),
                "inline_policies": json.loads(r["inline_policies_json"]),
                "trust_policy": json.loads(r["trust_policy_json"]) if r["trust_policy_json"] else None,
                "notes": r["notes"],
            }
            for r in rows
        ]
    }


@router.get("/identities/{principal_name}")
def get_identity_detail(
    principal_name: str,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Retrieve a single IAM principal with expanded attached and boundary policy documents."""
    with readonly_evidence_cursor(settings) as cur:
        row = cur.execute(
            "SELECT * FROM iam_identities WHERE principal_name = ?",
            (principal_name.strip(),),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="IAM identity not found")

        policy_rows = cur.execute("SELECT * FROM iam_policies").fetchall()
        policy_map = {
            p["policy_name"]: {
                "policy_name": p["policy_name"],
                "policy_arn": p["policy_arn"],
                "policy_type": p["policy_type"],
                "description": p["description"],
                "document": json.loads(p["document_json"]),
            }
            for p in policy_rows
        }

    attached = json.loads(row["attached_policies_json"])
    boundary_name = row["permission_boundary"]
    return {
        "principal_name": row["principal_name"],
        "principal_type": row["principal_type"],
        "arn": row["arn"],
        "access_key_prefix": row["access_key_prefix"],
        "status": row["status"],
        "tags": json.loads(row["tags_json"]),
        "permission_boundary": policy_map.get(boundary_name) if boundary_name else None,
        "attached_policies": [policy_map[p] for p in attached if p in policy_map],
        "inline_policies": json.loads(row["inline_policies_json"]),
        "trust_policy": json.loads(row["trust_policy_json"]) if row["trust_policy_json"] else None,
        "notes": row["notes"],
    }


@router.get("/policies")
def list_policies(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    """List all managed and boundary IAM policy documents."""
    with readonly_evidence_cursor(settings) as cur:
        rows = cur.execute("SELECT * FROM iam_policies ORDER BY policy_type ASC, policy_name ASC").fetchall()
    return {
        "items": [
            {
                "policy_name": r["policy_name"],
                "policy_arn": r["policy_arn"],
                "policy_type": r["policy_type"],
                "description": r["description"],
                "document": json.loads(r["document_json"]),
            }
            for r in rows
        ]
    }


@router.get("/topology")
def get_topology(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    """Build a structural relationship graph across workloads, IAM roles, policies, and resources."""
    with readonly_evidence_cursor(settings) as cur:
        identities = cur.execute(
            "SELECT principal_name, principal_type, status, permission_boundary, attached_policies_json, inline_policies_json, trust_policy_json FROM iam_identities"
        ).fetchall()
        resources = cur.execute(
            "SELECT resource_id, resource_type, classification, kms_key_id, metadata_json FROM cloud_resources"
        ).fetchall()

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []

    focus_identities = {
        "ci-runner-build-role",
        "ops-automation-broker",
        "lambda-kms-rotator-exec",
        "lambda-telemetry-exec",
        "svc-dr-replicator",
        "prod-readonly-auditor",
        "cross-acct-partner-sync",
        "sec-admin-breakglass",
        "analytics-nightly-etl",
        "svc-legacy-deploy",
    }

    for ident in identities:
        name = ident["principal_name"]
        if name not in focus_identities:
            continue
        nodes.append(
            {
                "id": f"id:{name}",
                "label": name,
                "kind": ident["principal_type"],
                "status": ident["status"],
                "boundary": ident["permission_boundary"],
            }
        )
        trust = json.loads(ident["trust_policy_json"]) if ident["trust_policy_json"] else None
        if trust:
            for stmt in trust.get("Statement", []):
                princ = stmt.get("Principal", {})
                if "Service" in princ:
                    svc = princ["Service"]
                    svc_id = f"svc:{svc}"
                    if not any(n["id"] == svc_id for n in nodes):
                        nodes.append({"id": svc_id, "label": svc, "kind": "AWSService", "status": "active"})
                    edges.append({"source": svc_id, "target": f"id:{name}", "relation": "trusts"})
                if "AWS" in princ:
                    aws_val = str(princ["AWS"])
                    if ":root" in aws_val and "492018473920" in aws_val:
                        edges.append({"source": "acct:492018473920", "target": f"id:{name}", "relation": "account-trust"})

        inline = json.loads(ident["inline_policies_json"])
        for doc in inline.values():
            for stmt in doc.get("Statement", []):
                actions = stmt.get("Action", [])
                if isinstance(actions, str):
                    actions = [actions]
                if "iam:PassRole" in actions:
                    edges.append({"source": f"id:{name}", "target": "id:lambda-kms-rotator-exec", "relation": "iam:PassRole"})
                    edges.append({"source": f"id:{name}", "target": "id:lambda-telemetry-exec", "relation": "iam:PassRole"})

    nodes.append({"id": "acct:492018473920", "label": "Account Root (492018473920)", "kind": "Account", "status": "active"})

    for res in resources:
        rid = res["resource_id"]
        nodes.append(
            {
                "id": f"res:{rid}",
                "label": rid,
                "kind": res["resource_type"],
                "classification": res["classification"],
            }
        )
        meta = json.loads(res["metadata_json"])
        if res["resource_type"] == "ComputeWorkload" and meta.get("attached_role"):
            edges.append({"source": f"res:{rid}", "target": f"id:{meta['attached_role']}", "relation": "instance-profile"})
        if res["kms_key_id"] and res["resource_type"] != "KMSKey":
            edges.append({"source": f"res:{rid}", "target": f"res:{res['kms_key_id']}", "relation": "encrypted-by"})

    return {"nodes": nodes, "edges": edges}


@router.post("/simulate")
def run_iam_simulation(
    req: SimulateRequest,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Run read-only IAM policy, boundary, and trust policy evaluation."""
    conn = open_evidence_readonly(settings.evidence_db_path)
    try:
        return simulate_access(
            conn=conn,
            principal_name=req.principal_name.strip(),
            action=req.action.strip(),
            resource=req.resource.strip(),
            context=req.context,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    finally:
        conn.close()
