"""AWS-inspired IAM policy, permission boundary, and trust condition evaluation engine."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import sqlite3
from typing import Any

from .seed_data import ACCOUNT_ID


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _wildcard_match(pattern: str, target: str) -> bool:
    if pattern == "*":
        return True
    return fnmatch.fnmatchcase(target, pattern)


def _match_action(stmt_actions: Any, action: str) -> bool:
    return any(_wildcard_match(pat.lower(), action.lower()) for pat in _as_list(stmt_actions))


def _match_resource(stmt_resources: Any, resource: str) -> bool:
    return any(_wildcard_match(pat, resource) for pat in _as_list(stmt_resources))


def _eval_condition(condition_block: dict[str, Any] | None, context: dict[str, Any]) -> tuple[bool, list[str]]:
    if not condition_block:
        return True, []

    notes: list[str] = []
    for operator, checks in condition_block.items():
        if not isinstance(checks, dict):
            return False, [f"Malformed condition operator: {operator}"]

        for key, expected_raw in checks.items():
            expected_vals = _as_list(expected_raw)
            actual = context.get(key)

            if operator == "StringEquals":
                if actual is None or str(actual) not in expected_vals:
                    return False, [f"Condition failed {operator} {key} (expected {expected_vals}, got {actual!r})"]
                notes.append(f"Matched {operator} {key}={actual}")

            elif operator == "StringNotEquals":
                if actual is not None and str(actual) in expected_vals:
                    return False, [f"Condition failed {operator} {key} (forbidden {actual!r})"]
                notes.append(f"Matched {operator} {key}")

            elif operator == "StringLike":
                if actual is None or not any(_wildcard_match(exp, str(actual)) for exp in expected_vals):
                    return False, [f"Condition failed {operator} {key} (expected {expected_vals}, got {actual!r})"]
                notes.append(f"Matched {operator} {key}={actual}")

            elif operator == "ArnLike":
                if actual is None or not any(_wildcard_match(exp, str(actual)) for exp in expected_vals):
                    return False, [f"Condition failed {operator} {key} (expected {expected_vals}, got {actual!r})"]
                notes.append(f"Matched {operator} {key}={actual}")

            elif operator == "IpAddress":
                if actual is None:
                    return False, [f"Condition failed {operator} {key} (missing source IP)"]
                try:
                    ip_obj = ipaddress.ip_address(str(actual))
                    matched = any(ip_obj in ipaddress.ip_network(cidr, strict=False) for cidr in expected_vals)
                except ValueError:
                    matched = False
                if not matched:
                    return False, [f"Condition failed {operator} {key} ({actual} not in {expected_vals})"]
                notes.append(f"Matched {operator} {key}={actual}")

            elif operator == "Bool":
                actual_str = str(actual).lower() if actual is not None else ""
                if actual_str not in [v.lower() for v in expected_vals]:
                    return False, [f"Condition failed {operator} {key} (expected {expected_vals}, got {actual!r})"]
                notes.append(f"Matched {operator} {key}={actual_str}")

            else:
                return False, [f"Unsupported condition operator: {operator}"]

    return True, notes


def _evaluate_policy_docs(
    docs: list[tuple[str, dict[str, Any]]],
    action: str,
    resource: str,
    context: dict[str, Any],
) -> tuple[bool, bool, list[str]]:
    """Return (explicit_allow, explicit_deny, trace_notes)."""
    explicit_allow = False
    explicit_deny = False
    trace: list[str] = []

    for policy_label, doc in docs:
        for stmt in doc.get("Statement", []):
            if not _match_action(stmt.get("Action"), action):
                continue
            if not _match_resource(stmt.get("Resource"), resource):
                continue
            cond_ok, cond_notes = _eval_condition(stmt.get("Condition"), context)
            if not cond_ok:
                trace.append(f"[{policy_label}] Condition mismatch on {stmt.get('Sid', 'Statement')}: {'; '.join(cond_notes)}")
                continue

            effect = stmt.get("Effect", "Deny")
            sid = stmt.get("Sid", "UnnamedStatement")
            if effect == "Deny":
                explicit_deny = True
                trace.append(f"[{policy_label}] Explicit DENY via {sid}")
            elif effect == "Allow":
                explicit_allow = True
                note_suffix = f" ({'; '.join(cond_notes)})" if cond_notes else ""
                trace.append(f"[{policy_label}] Explicit ALLOW via {sid}{note_suffix}")

    return explicit_allow, explicit_deny, trace


def _load_policies_map(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    rows = conn.execute("SELECT policy_name, document_json FROM iam_policies").fetchall()
    return {row["policy_name"]: json.loads(row["document_json"]) for row in rows}


def _load_identity(conn: sqlite3.Connection, principal_name: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM iam_identities WHERE principal_name = ?", (principal_name,)).fetchone()
    if row is None:
        return None
    return {
        "principal_name": row["principal_name"],
        "principal_type": row["principal_type"],
        "arn": row["arn"],
        "status": row["status"],
        "tags": json.loads(row["tags_json"]),
        "permission_boundary": row["permission_boundary"],
        "attached_policies": json.loads(row["attached_policies_json"]),
        "inline_policies": json.loads(row["inline_policies_json"]),
        "trust_policy": json.loads(row["trust_policy_json"]) if row["trust_policy_json"] else None,
    }


def simulate_access(
    conn: sqlite3.Connection,
    principal_name: str,
    action: str,
    resource: str,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate identity policies, permission boundary, and target trust policy if sts:AssumeRole."""
    identity = _load_identity(conn, principal_name)
    if identity is None:
        raise ValueError(f"Unknown IAM principal: {principal_name}")

    policies_map = _load_policies_map(conn)
    eval_ctx: dict[str, Any] = dict(context or {})
    # Populate caller principal tags automatically into context unless overridden
    for tag_key, tag_val in identity["tags"].items():
        eval_ctx.setdefault(f"aws:PrincipalTag/{tag_key}", tag_val)

    identity_docs: list[tuple[str, dict[str, Any]]] = []
    for pname in identity["attached_policies"]:
        if pname in policies_map:
            identity_docs.append((f"Managed:{pname}", policies_map[pname]))
    for iname, idoc in identity["inline_policies"].items():
        identity_docs.append((f"Inline:{iname}", idoc))

    id_allow, id_deny, trace = _evaluate_policy_docs(identity_docs, action, resource, eval_ctx)

    boundary_name = identity["permission_boundary"]
    boundary_allow = True
    boundary_deny = False
    if boundary_name:
        bdoc = policies_map.get(boundary_name)
        if bdoc is None:
            boundary_allow = False
            trace.append(f"[Boundary:{boundary_name}] Missing boundary policy document")
        else:
            boundary_allow, boundary_deny, btrace = _evaluate_policy_docs(
                [(f"Boundary:{boundary_name}", bdoc)], action, resource, eval_ctx
            )
            trace.extend(btrace)
            if not boundary_allow and not boundary_deny:
                trace.append(f"[Boundary:{boundary_name}] Implicitly denied (action/resource not allowed by boundary)")
    else:
        trace.append("[Boundary] None attached to principal")

    trust_evaluated = False
    trust_allowed = True
    if action.lower() == "sts:assumerole" and ":role/" in resource:
        target_role_name = resource.split(":role/")[-1]
        target_role = _load_identity(conn, target_role_name)
        if target_role is None or target_role["trust_policy"] is None:
            trust_evaluated = True
            trust_allowed = False
            trace.append(f"[Trust:{target_role_name}] Target role or trust policy not found")
        else:
            trust_evaluated = True
            trust_doc = target_role["trust_policy"]
            trust_matched = False
            for stmt in trust_doc.get("Statement", []):
                if not _match_action(stmt.get("Action"), "sts:AssumeRole"):
                    continue
                principal_block = stmt.get("Principal", {})
                aws_principals = _as_list(principal_block.get("AWS"))
                svc_principals = _as_list(principal_block.get("Service"))
                caller_arn = identity["arn"]
                root_arn = f"arn:aws:iam::{ACCOUNT_ID}:root"
                principal_ok = (
                    "*" in aws_principals
                    or caller_arn in aws_principals
                    or root_arn in aws_principals
                    or eval_ctx.get("aws:PrincipalService") in svc_principals
                )
                if not principal_ok:
                    trace.append(f"[Trust:{target_role_name}] Caller principal {caller_arn} not trusted by {stmt.get('Sid', 'Statement')}")
                    continue
                cond_ok, cond_notes = _eval_condition(stmt.get("Condition"), eval_ctx)
                if not cond_ok:
                    trace.append(f"[Trust:{target_role_name}] {'; '.join(cond_notes)}")
                    continue
                if stmt.get("Effect") == "Allow":
                    trust_matched = True
                    trace.append(f"[Trust:{target_role_name}] Trust policy ALLOW ({'; '.join(cond_notes) or 'unconditional'})")
                else:
                    trust_matched = False
                    trace.append(f"[Trust:{target_role_name}] Trust policy DENY")
                    break
            trust_allowed = trust_matched

    if identity["status"] == "disabled":
        allowed = False
        reason = f"Principal '{principal_name}' is disabled."
    elif id_deny or boundary_deny:
        allowed = False
        reason = "Explicitly denied by identity policy or permission boundary."
    elif not id_allow:
        allowed = False
        reason = "Implicitly denied (no matching Allow in identity policies)."
    elif not boundary_allow:
        allowed = False
        reason = f"Blocked by permission boundary '{boundary_name}'."
    elif trust_evaluated and not trust_allowed:
        allowed = False
        reason = "Target role trust policy rejected the AssumeRole request."
    else:
        allowed = True
        reason = "Allowed after evaluating identity policies, permission boundary, and trust conditions."

    return {
        "principal_name": principal_name,
        "principal_arn": identity["arn"],
        "action": action,
        "resource": resource,
        "allowed": allowed,
        "decision_reason": reason,
        "permission_boundary": boundary_name,
        "trust_evaluated": trust_evaluated,
        "evaluated_context": eval_ctx,
        "trace": trace,
    }
