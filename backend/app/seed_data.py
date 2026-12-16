"""Deterministic high-density simulated cloud evidence generator for AETHER SYSTEMS."""

from __future__ import annotations

import base64
import gzip
import io
import json
import os
import random
import sqlite3
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ACCOUNT_ID = "492018473920"
PRIMARY_REGION = "us-east-1"
SECONDARY_REGION = "us-west-2"

BASE_TIME = datetime(2026, 11, 16, 0, 0, 0, tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_iam_policies() -> list[dict[str, Any]]:
    """Return managed and boundary IAM policy documents."""
    return [
        {
            "policy_name": "AetherStandardBoundary",
            "policy_arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/AetherStandardBoundary",
            "policy_type": "permission_boundary",
            "description": "Enterprise permission boundary intended to block direct IAM/KMS/Secrets escalation.",
            "document": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AllowStandardComputeAndLambda",
                        "Effect": "Allow",
                        "Action": [
                            "s3:GetObject",
                            "s3:PutObject",
                            "s3:ListBucket",
                            "logs:*",
                            "cloudwatch:PutMetricData",
                            "lambda:CreateFunction",
                            "lambda:UpdateFunctionCode",
                            "lambda:InvokeFunction",
                            "lambda:GetFunction",
                            "iam:PassRole",
                            "sts:AssumeRole",
                        ],
                        "Resource": "*",
                    },
                    {
                        "Sid": "DenyDirectAdminPolicyChanges",
                        "Effect": "Deny",
                        "Action": [
                            "iam:AttachRolePolicy",
                            "iam:PutRolePolicy",
                            "iam:DeleteRolePermissionsBoundary",
                            "iam:CreateUser",
                            "iam:CreateAccessKey",
                        ],
                        "Resource": "*",
                    },
                    {
                        "Sid": "DenyDirectCrownJewelAccess",
                        "Effect": "Deny",
                        "Action": [
                            "secretsmanager:GetSecretValue",
                            "kms:Decrypt",
                            "kms:CreateGrant",
                        ],
                        "Resource": [
                            f"arn:aws:secretsmanager:{PRIMARY_REGION}:{ACCOUNT_ID}:secret:prod/*",
                            f"arn:aws:kms:{PRIMARY_REGION}:{ACCOUNT_ID}:key/*",
                        ],
                    },
                ],
            },
        },
        {
            "policy_name": "CIRunnerBuildPolicy",
            "policy_arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/CIRunnerBuildPolicy",
            "policy_type": "managed",
            "description": "Permissions for CI runners to read build caches and assume deployment helpers.",
            "document": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "ReadBuildDiagnosticsAndArtifacts",
                        "Effect": "Allow",
                        "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                        "Resource": [
                            "arn:aws:s3:::aether-build-diagnostics",
                            "arn:aws:s3:::aether-build-diagnostics/*",
                            "arn:aws:s3:::aether-staging-artifacts-old",
                            "arn:aws:s3:::aether-staging-artifacts-old/*",
                        ],
                    },
                    {
                        "Sid": "AllowIAMReadAndSTSAssume",
                        "Effect": "Allow",
                        "Action": [
                            "iam:ListRoles",
                            "iam:GetRole",
                            "iam:GetRolePolicy",
                            "iam:GetPolicy",
                            "iam:GetPolicyVersion",
                            "sts:AssumeRole",
                            "sts:GetCallerIdentity",
                        ],
                        "Resource": "*",
                    },
                ],
            },
        },
        {
            "policy_name": "KmsSecretsMaintainerPolicy",
            "policy_arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/KmsSecretsMaintainerPolicy",
            "policy_type": "managed",
            "description": "High-privilege cryptographic rotation policy for automated Lambda key rotators.",
            "document": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "ManageVaultKeysAndGrants",
                        "Effect": "Allow",
                        "Action": [
                            "kms:CreateGrant",
                            "kms:Decrypt",
                            "kms:DescribeKey",
                            "kms:ListKeys",
                            "kms:ListAliases",
                        ],
                        "Resource": f"arn:aws:kms:{PRIMARY_REGION}:{ACCOUNT_ID}:key/9f4c2a1e-88b3-4d71-a012-77c89e12b401",
                    },
                    {
                        "Sid": "ReadProdAetherSecrets",
                        "Effect": "Allow",
                        "Action": [
                            "secretsmanager:GetSecretValue",
                            "secretsmanager:DescribeSecret",
                            "secretsmanager:ListSecrets",
                        ],
                        "Resource": f"arn:aws:secretsmanager:{PRIMARY_REGION}:{ACCOUNT_ID}:secret:prod/aether/*",
                    },
                    {
                        "Sid": "ReadVaultArchives",
                        "Effect": "Allow",
                        "Action": ["s3:GetObject", "s3:ListBucket"],
                        "Resource": [
                            "arn:aws:s3:::aether-vault-archives-prod",
                            "arn:aws:s3:::aether-vault-archives-prod/*",
                        ],
                    },
                ],
            },
        },
        {
            "policy_name": "AnalyticsReadOnlyLakePolicy",
            "policy_arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/AnalyticsReadOnlyLakePolicy",
            "policy_type": "managed",
            "description": "Batch ETL read access to telemetry lake.",
            "document": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:GetObject", "s3:ListBucket"],
                        "Resource": [
                            "arn:aws:s3:::aether-telemetry-lake",
                            "arn:aws:s3:::aether-telemetry-lake/*",
                        ],
                    }
                ],
            },
        },
        {
            "policy_name": "TelemetryLambdaExecPolicy",
            "policy_arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/TelemetryLambdaExecPolicy",
            "policy_type": "managed",
            "description": "Restricted Lambda execution policy for metrics export.",
            "document": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:PutObject", "logs:CreateLogStream", "logs:PutLogEvents"],
                        "Resource": [
                            "arn:aws:s3:::aether-telemetry-lake/*",
                            f"arn:aws:logs:{PRIMARY_REGION}:{ACCOUNT_ID}:log-group:/aws/lambda/*",
                        ],
                    }
                ],
            },
        },
        {
            "policy_name": "SecurityAuditorReadOnly",
            "policy_arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/SecurityAuditorReadOnly",
            "policy_type": "managed",
            "description": "Read-only governance audit permissions.",
            "document": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["iam:List*", "iam:Get*", "cloudtrail:LookupEvents", "s3:GetBucketPolicy"],
                        "Resource": "*",
                    }
                ],
            },
        },
        {
            "policy_name": "DRReplicatorStoragePolicy",
            "policy_arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/DRReplicatorStoragePolicy",
            "policy_type": "managed",
            "description": "Dormant disaster-recovery replication storage permissions (lacks KMS key policy until granted).",
            "document": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "ReplicateVaultAndStagingBuckets",
                        "Effect": "Allow",
                        "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:PutBucketPolicy"],
                        "Resource": [
                            "arn:aws:s3:::aether-vault-archives-prod",
                            "arn:aws:s3:::aether-vault-archives-prod/*",
                            "arn:aws:s3:::aether-dr-staging-egress",
                            "arn:aws:s3:::aether-dr-staging-egress/*",
                        ],
                    }
                ],
            },
        },
        {
            "policy_name": "PlatformAdminFullAccess",
            "policy_arn": f"arn:aws:iam::{ACCOUNT_ID}:policy/PlatformAdminFullAccess",
            "policy_type": "managed",
            "description": "Break-glass platform administrator permissions.",
            "document": {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
            },
        },
    ]


def _build_iam_identities() -> list[dict[str, Any]]:
    """Return 28 realistic IAM roles, users, and service accounts."""
    identities: list[dict[str, Any]] = [
        {
            "principal_name": "ci-runner-build-role",
            "principal_type": "IAMRole",
            "arn": f"arn:aws:iam::{ACCOUNT_ID}:role/ci-runner-build-role",
            "access_key_prefix": "ASIAW4X9K2M7Q8N3LP4R",
            "status": "active",
            "tags": {"team": "platform-ci", "env": "ci", "owner": "build-eng"},
            "permission_boundary": "AetherStandardBoundary",
            "attached_policies": ["CIRunnerBuildPolicy"],
            "inline_policies": {},
            "trust_policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
            "notes": "Attached to ephemeral CI runner fleet (wkld-ci-runner-*).",
        },
        {
            "principal_name": "ops-automation-broker",
            "principal_type": "IAMRole",
            "arn": f"arn:aws:iam::{ACCOUNT_ID}:role/ops-automation-broker",
            "access_key_prefix": "ASIAW4X9K9Z1T5V2M8BC",
            "status": "active",
            "tags": {"team": "platform-ops", "env": "prod", "owner": "sre"},
            "permission_boundary": "AetherStandardBoundary",
            "attached_policies": ["SecurityAuditorReadOnly"],
            "inline_policies": {
                "ops-broker-deploy-inline": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "AllowFunctionDeploymentWithPassRole",
                            "Effect": "Allow",
                            "Action": [
                                "lambda:CreateFunction",
                                "lambda:UpdateFunctionCode",
                                "lambda:InvokeFunction",
                                "lambda:GetFunction",
                            ],
                            "Resource": f"arn:aws:lambda:{PRIMARY_REGION}:{ACCOUNT_ID}:function:aether-*",
                        },
                        {
                            "Sid": "PassLambdaExecutionRoles",
                            "Effect": "Allow",
                            "Action": "iam:PassRole",
                            "Resource": f"arn:aws:iam::{ACCOUNT_ID}:role/lambda-*-exec",
                            "Condition": {
                                "StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}
                            },
                        },
                    ],
                }
            },
            "trust_policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AllowPlatformTeams",
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                        "Action": "sts:AssumeRole",
                        "Condition": {
                            "StringLike": {"aws:PrincipalTag/team": "platform-*"}
                        },
                    }
                ],
            },
            "notes": "Operations orchestration role; trust policy relaxed in snap-20261117-1640.",
        },
        {
            "principal_name": "lambda-kms-rotator-exec",
            "principal_type": "IAMRole",
            "arn": f"arn:aws:iam::{ACCOUNT_ID}:role/lambda-kms-rotator-exec",
            "access_key_prefix": "ASIAW4X9L7P3R6D1W9XY",
            "status": "active",
            "tags": {"team": "sec-crypto", "env": "prod", "owner": "secops"},
            "permission_boundary": None,
            "attached_policies": ["KmsSecretsMaintainerPolicy"],
            "inline_policies": {},
            "trust_policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AllowLambdaServiceWithBroadSourceArn",
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                        "Condition": {
                            "ArnLike": {
                                "aws:SourceArn": f"arn:aws:lambda:{PRIMARY_REGION}:{ACCOUNT_ID}:function:aether-*"
                            }
                        },
                    }
                ],
            },
            "notes": "Lambda execution role without permission boundary; holds KMS grant and prod secret read access.",
        },
        {
            "principal_name": "lambda-telemetry-exec",
            "principal_type": "IAMRole",
            "arn": f"arn:aws:iam::{ACCOUNT_ID}:role/lambda-telemetry-exec",
            "access_key_prefix": "ASIAW4X9TEL000003333",
            "status": "active",
            "tags": {"team": "observability", "env": "prod"},
            "permission_boundary": "AetherStandardBoundary",
            "attached_policies": ["TelemetryLambdaExecPolicy"],
            "inline_policies": {},
            "trust_policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
            "notes": "Bounded Lambda execution role for telemetry collection.",
        },
        {
            "principal_name": "svc-dr-replicator",
            "principal_type": "ServiceAccount",
            "arn": f"arn:aws:iam::{ACCOUNT_ID}:user/svc-dr-replicator",
            "access_key_prefix": "AKIAW4X9DRREP8821004",
            "status": "dormant",
            "tags": {"team": "disaster-recovery", "env": "prod", "lifecycle": "legacy"},
            "permission_boundary": None,
            "attached_policies": ["DRReplicatorStoragePolicy"],
            "inline_policies": {},
            "trust_policy": None,
            "notes": "Legacy disaster-recovery service account; dormant since Q2 migration.",
        },
        {
            "principal_name": "svc-legacy-deploy",
            "principal_type": "IAMUser",
            "arn": f"arn:aws:iam::{ACCOUNT_ID}:user/svc-legacy-deploy",
            "access_key_prefix": "AKIAW4X9DECOY0000111",
            "status": "disabled",
            "tags": {"team": "legacy", "env": "decommissioned"},
            "permission_boundary": "AetherStandardBoundary",
            "attached_policies": [],
            "inline_policies": {},
            "trust_policy": None,
            "notes": "Decommissioned deployment user targeted by external credential-stuffing noise.",
        },
        {
            "principal_name": "analytics-nightly-etl",
            "principal_type": "IAMRole",
            "arn": f"arn:aws:iam::{ACCOUNT_ID}:role/analytics-nightly-etl",
            "access_key_prefix": "ASIAW4X9ETL000002222",
            "status": "active",
            "tags": {"team": "data-eng", "env": "prod"},
            "permission_boundary": "AetherStandardBoundary",
            "attached_policies": ["AnalyticsReadOnlyLakePolicy"],
            "inline_policies": {},
            "trust_policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
            "notes": "Scheduled 02:00 UTC telemetry lake ETL job.",
        },
        {
            "principal_name": "prod-readonly-auditor",
            "principal_type": "IAMRole",
            "arn": f"arn:aws:iam::{ACCOUNT_ID}:role/prod-readonly-auditor",
            "access_key_prefix": "ASIAW4X9AUD000004444",
            "status": "active",
            "tags": {"team": "secops", "env": "prod"},
            "permission_boundary": "AetherStandardBoundary",
            "attached_policies": ["SecurityAuditorReadOnly"],
            "inline_policies": {},
            "trust_policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                        "Action": "sts:AssumeRole",
                        "Condition": {"IpAddress": {"aws:SourceIp": "10.40.0.0/16"}},
                    }
                ],
            },
            "notes": "Restricted to corporate VPN/internal CIDR 10.40.0.0/16.",
        },
        {
            "principal_name": "cross-acct-partner-sync",
            "principal_type": "IAMRole",
            "arn": f"arn:aws:iam::{ACCOUNT_ID}:role/cross-acct-partner-sync",
            "access_key_prefix": "ASIAW4X9PRT000005555",
            "status": "unused",
            "tags": {"team": "integrations", "env": "staging"},
            "permission_boundary": "AetherStandardBoundary",
            "attached_policies": ["AnalyticsReadOnlyLakePolicy"],
            "inline_policies": {},
            "trust_policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::771920441008:root"},
                        "Action": "sts:AssumeRole",
                        "Condition": {"StringEquals": {"sts:ExternalId": "PARTNER-SYNC-9941"}},
                    }
                ],
            },
            "notes": "Unused partner integration role guarded by ExternalId.",
        },
        {
            "principal_name": "sec-admin-breakglass",
            "principal_type": "IAMRole",
            "arn": f"arn:aws:iam::{ACCOUNT_ID}:role/sec-admin-breakglass",
            "access_key_prefix": "ASIAW4X9BRK000006666",
            "status": "active",
            "tags": {"team": "secops", "env": "prod"},
            "permission_boundary": None,
            "attached_policies": ["PlatformAdminFullAccess"],
            "inline_policies": {},
            "trust_policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:user/ciso-oncall"},
                        "Action": "sts:AssumeRole",
                        "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                    }
                ],
            },
            "notes": "MFA-gated emergency role.",
        },
    ]

    # Add 18 additional realistic enterprise roles/users for authentic directory density (total 28)
    extra_specs = [
        ("svc-terraform-ci", "ServiceAccount", "platform-iac", "ASIAW4X9TF0000000001", "AetherStandardBoundary", ["SecurityAuditorReadOnly"]),
        ("eks-node-group-role", "IAMRole", "k8s-core", "ASIAW4X9EKS000000002", "AetherStandardBoundary", ["AnalyticsReadOnlyLakePolicy"]),
        ("rds-enhanced-monitoring", "IAMRole", "dba", "ASIAW4X9RDS000000003", "AetherStandardBoundary", ["TelemetryLambdaExecPolicy"]),
        ("cloudtrail-ingest-svc", "ServiceAccount", "secops", "ASIAW4X9CT0000000004", "AetherStandardBoundary", ["SecurityAuditorReadOnly"]),
        ("waf-log-forwarder", "IAMRole", "netsec", "ASIAW4X9WAF000000005", "AetherStandardBoundary", ["TelemetryLambdaExecPolicy"]),
        ("billing-cost-exporter", "IAMRole", "finops", "ASIAW4X9FIN000000006", "AetherStandardBoundary", ["SecurityAuditorReadOnly"]),
        ("ciso-oncall", "IAMUser", "secops", "AKIAW4X9CISO00000007", None, ["SecurityAuditorReadOnly"]),
        ("sre-lead-mchen", "IAMUser", "sre", "AKIAW4X9MCHEN0000008", "AetherStandardBoundary", ["SecurityAuditorReadOnly"]),
        ("sre-eng-akapur", "IAMUser", "sre", "AKIAW4X9AKAP00000009", "AetherStandardBoundary", ["SecurityAuditorReadOnly"]),
        ("dev-ml-workbench", "IAMRole", "ml-platform", "ASIAW4X9ML0000000010", "AetherStandardBoundary", ["AnalyticsReadOnlyLakePolicy"]),
        ("backup-vault-operator", "IAMRole", "infra", "ASIAW4X9BKP000000011", "AetherStandardBoundary", ["DRReplicatorStoragePolicy"]),
        ("ecs-api-gateway-task", "IAMRole", "backend", "ASIAW4X9API000000012", "AetherStandardBoundary", ["TelemetryLambdaExecPolicy"]),
        ("cdn-cache-warmer", "ServiceAccount", "edge", "ASIAW4X9CDN000000013", "AetherStandardBoundary", ["AnalyticsReadOnlyLakePolicy"]),
        ("vuln-scanner-agent", "IAMRole", "appsec", "ASIAW4X9SCN000000014", "AetherStandardBoundary", ["SecurityAuditorReadOnly"]),
        ("artifact-signer-bot", "ServiceAccount", "release", "ASIAW4X9SIG000000015", "AetherStandardBoundary", ["CIRunnerBuildPolicy"]),
        ("qa-ephemeral-runner", "IAMRole", "qa", "ASIAW4X9QA0000000016", "AetherStandardBoundary", ["CIRunnerBuildPolicy"]),
        ("sso-read-support", "IAMRole", "support", "ASIAW4X9SUP000000017", "AetherStandardBoundary", ["SecurityAuditorReadOnly"]),
        ("compliance-config-recorder", "IAMRole", "governance", "ASIAW4X9CFG000000018", "AetherStandardBoundary", ["SecurityAuditorReadOnly"]),
    ]

    for name, ptype, team, key_prefix, boundary, policies in extra_specs:
        arn_kind = "user" if ptype in ("IAMUser", "ServiceAccount") else "role"
        identities.append(
            {
                "principal_name": name,
                "principal_type": ptype,
                "arn": f"arn:aws:iam::{ACCOUNT_ID}:{arn_kind}/{name}",
                "access_key_prefix": key_prefix,
                "status": "active",
                "tags": {"team": team, "env": "prod"},
                "permission_boundary": boundary,
                "attached_policies": policies,
                "inline_policies": {},
                "trust_policy": (
                    {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "ec2.amazonaws.com"},
                                "Action": "sts:AssumeRole",
                            }
                        ],
                    }
                    if arn_kind == "role"
                    else None
                ),
                "notes": f"Standard {team} enterprise identity.",
            }
        )

    return identities


def _build_resources() -> list[dict[str, Any]]:
    return [
        {
            "resource_id": "aether-build-diagnostics",
            "resource_type": "S3Bucket",
            "region": PRIMARY_REGION,
            "classification": "internal",
            "owner_team": "build-eng",
            "kms_key_id": None,
            "metadata": {
                "public_access_block": True,
                "versioning": "Enabled",
                "purpose": "Temporary CI runner diagnostic bundles",
            },
        },
        {
            "resource_id": "aether-staging-artifacts-old",
            "resource_type": "S3Bucket",
            "region": PRIMARY_REGION,
            "classification": "public-legacy-decoy",
            "owner_team": "legacy",
            "kms_key_id": None,
            "metadata": {
                "public_access_block": False,
                "versioning": "Suspended",
                "purpose": "Deprecated 2025 build healthcheck bucket (contains no sensitive assets)",
            },
        },
        {
            "resource_id": "aether-telemetry-lake",
            "resource_type": "S3Bucket",
            "region": PRIMARY_REGION,
            "classification": "internal",
            "owner_team": "data-eng",
            "kms_key_id": None,
            "metadata": {
                "public_access_block": True,
                "versioning": "Enabled",
                "purpose": "High-volume operational metrics lake",
            },
        },
        {
            "resource_id": "aether-vault-archives-prod",
            "resource_type": "S3Bucket",
            "region": PRIMARY_REGION,
            "classification": "restricted-crown-jewel",
            "owner_team": "sec-crypto",
            "kms_key_id": "9f4c2a1e-88b3-4d71-a012-77c89e12b401",
            "metadata": {
                "public_access_block": True,
                "versioning": "Enabled",
                "purpose": "KMS-encrypted signing bundles and cryptographic custody archives",
            },
        },
        {
            "resource_id": "aether-dr-staging-egress",
            "resource_type": "S3Bucket",
            "region": PRIMARY_REGION,
            "classification": "restricted",
            "owner_team": "disaster-recovery",
            "kms_key_id": "9f4c2a1e-88b3-4d71-a012-77c89e12b401",
            "metadata": {
                "public_access_block": True,
                "versioning": "Enabled",
                "purpose": "DR replication staging bucket",
            },
        },
        {
            "resource_id": "aether-cloudtrail-logs",
            "resource_type": "S3Bucket",
            "region": PRIMARY_REGION,
            "classification": "immutable-audit",
            "owner_team": "secops",
            "kms_key_id": "2c88e01f-11a4-49b2-9104-11a2b3c4d5e6",
            "metadata": {"public_access_block": True, "object_lock": "COMPLIANCE"},
        },
        {
            "resource_id": "9f4c2a1e-88b3-4d71-a012-77c89e12b401",
            "resource_type": "KMSKey",
            "region": PRIMARY_REGION,
            "classification": "restricted-crown-jewel",
            "owner_team": "sec-crypto",
            "kms_key_id": "9f4c2a1e-88b3-4d71-a012-77c89e12b401",
            "metadata": {
                "alias": "alias/aether-vault-cmk",
                "arn": f"arn:aws:kms:{PRIMARY_REGION}:{ACCOUNT_ID}:key/9f4c2a1e-88b3-4d71-a012-77c89e12b401",
                "key_state": "Enabled",
                "rotation_enabled": True,
            },
        },
        {
            "resource_id": "2c88e01f-11a4-49b2-9104-11a2b3c4d5e6",
            "resource_type": "KMSKey",
            "region": PRIMARY_REGION,
            "classification": "internal",
            "owner_team": "secops",
            "kms_key_id": "2c88e01f-11a4-49b2-9104-11a2b3c4d5e6",
            "metadata": {
                "alias": "alias/aether-audit-logs-cmk",
                "arn": f"arn:aws:kms:{PRIMARY_REGION}:{ACCOUNT_ID}:key/2c88e01f-11a4-49b2-9104-11a2b3c4d5e6",
                "key_state": "Enabled",
            },
        },
        {
            "resource_id": "prod/aether/vault-master-seed",
            "resource_type": "SecretsManagerSecret",
            "region": PRIMARY_REGION,
            "classification": "restricted-crown-jewel",
            "owner_team": "sec-crypto",
            "kms_key_id": "9f4c2a1e-88b3-4d71-a012-77c89e12b401",
            "metadata": {
                "arn": f"arn:aws:secretsmanager:{PRIMARY_REGION}:{ACCOUNT_ID}:secret:prod/aether/vault-master-seed",
                "description": "Custody manifest & DR replication bootstrap credentials",
            },
        },
        {
            "resource_id": "wkld-ci-runner-07",
            "resource_type": "ComputeWorkload",
            "region": PRIMARY_REGION,
            "classification": "internal",
            "owner_team": "build-eng",
            "kms_key_id": None,
            "metadata": {
                "instance_id": "i-0a9f3c7e21b84d017",
                "attached_role": "ci-runner-build-role",
                "expected_cidr": "10.40.12.88/32",
                "expected_hours_utc": "09:00-18:00",
                "normal_user_agent": "aws-sdk-go/1.50.0",
            },
        },
        {
            "resource_id": "wkld-etl-worker-02",
            "resource_type": "ComputeWorkload",
            "region": PRIMARY_REGION,
            "classification": "internal",
            "owner_team": "data-eng",
            "kms_key_id": None,
            "metadata": {
                "instance_id": "i-08c2b19a77e31f402",
                "attached_role": "analytics-nightly-etl",
                "expected_cidr": "10.42.18.19/32",
                "expected_hours_utc": "02:00-02:30",
                "normal_user_agent": "Boto3/1.34.11",
            },
        },
    ]


def _build_config_snapshots() -> list[dict[str, Any]]:
    """Historical configuration snapshots showing drift, hotfixes, and temporary exposures."""
    return [
        {
            "snapshot_id": "snap-20261116-0800",
            "resource_type": "IAMRoleTrust",
            "resource_id": "ops-automation-broker",
            "captured_at": "2026-11-16T08:00:00Z",
            "changed_by": "sre-lead-mchen",
            "summary": "Baseline production trust policy with strict ExternalId and prod env tag.",
            "config_json": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "RequireProdEnvAndExternalId",
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                        "Action": "sts:AssumeRole",
                        "Condition": {
                            "StringEquals": {
                                "aws:PrincipalTag/env": "prod",
                                "sts:ExternalId": "AETHER-OPS-8812",
                            }
                        },
                    }
                ],
            },
            "diff_note": "Baseline strict trust policy.",
        },
        {
            "snapshot_id": "snap-20261117-1640",
            "resource_type": "IAMRoleTrust",
            "resource_id": "ops-automation-broker",
            "captured_at": "2026-11-17T16:40:00Z",
            "changed_by": "svc-terraform-ci",
            "summary": "Platform automation hotfix widened PrincipalTag condition and dropped sts:ExternalId.",
            "config_json": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AllowPlatformTeams",
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                        "Action": "sts:AssumeRole",
                        "Condition": {
                            "StringLike": {"aws:PrincipalTag/team": "platform-*"}
                        },
                    }
                ],
            },
            "diff_note": "REMOVED sts:ExternalId & env=prod; ADDED StringLike team=platform-*.",
        },
        {
            "snapshot_id": "snap-20261116-0900",
            "resource_type": "S3BucketPolicy",
            "resource_id": "aether-staging-artifacts-old",
            "captured_at": "2026-11-16T09:00:00Z",
            "changed_by": "legacy-migration",
            "summary": "Legacy bucket policy allowing public read on deprecated healthcheck prefix.",
            "config_json": {
                "block_public_access": False,
                "policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::aether-staging-artifacts-old/healthcheck-*",
                        }
                    ],
                },
            },
            "diff_note": "Historical low-impact misconfiguration (decoy).",
        },
        {
            "snapshot_id": "snap-20261118-0108",
            "resource_type": "S3BucketPolicy",
            "resource_id": "aether-build-diagnostics",
            "captured_at": "2026-11-18T01:08:00Z",
            "changed_by": "ci-runner-build-role",
            "summary": "Private baseline ACL on build diagnostics bucket.",
            "config_json": {"block_public_access": True, "acl": "private"},
            "diff_note": "Baseline private state.",
        },
        {
            "snapshot_id": "snap-20261118-0110",
            "resource_type": "S3BucketPolicy",
            "resource_id": "aether-build-diagnostics",
            "captured_at": "2026-11-18T01:10:00Z",
            "changed_by": "qa-ephemeral-runner",
            "summary": "Temporary debug ACL relaxation exposing runner-07 diagnostic artifacts.",
            "config_json": {
                "block_public_access": False,
                "acl": "public-read",
                "exposed_prefix": "runner-07/",
            },
            "diff_note": "DISABLED block_public_access; set ACL=public-read for 10 minutes.",
        },
        {
            "snapshot_id": "snap-20261118-0120",
            "resource_type": "S3BucketPolicy",
            "resource_id": "aether-build-diagnostics",
            "captured_at": "2026-11-18T01:20:00Z",
            "changed_by": "qa-ephemeral-runner",
            "summary": "Restored private ACL on build diagnostics bucket.",
            "config_json": {"block_public_access": True, "acl": "private"},
            "diff_note": "Reverted to private after diagnostic download.",
        },
        {
            "snapshot_id": "snap-20261116-0800-dr",
            "resource_type": "S3BucketPolicy",
            "resource_id": "aether-dr-staging-egress",
            "captured_at": "2026-11-16T08:00:00Z",
            "changed_by": "backup-vault-operator",
            "summary": "Baseline private DR staging bucket policy restricted to internal VPC endpoint.",
            "config_json": {
                "block_public_access": True,
                "policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "DenyNonVPCE",
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "s3:*",
                            "Resource": [
                                "arn:aws:s3:::aether-dr-staging-egress",
                                "arn:aws:s3:::aether-dr-staging-egress/*",
                            ],
                            "Condition": {"StringNotEquals": {"aws:SourceVpce": "vpce-0a8812f4"}},
                        }
                    ],
                },
            },
            "diff_note": "Baseline strict VPC-endpoint enforcement.",
        },
        {
            "snapshot_id": "snap-20261118-0235",
            "resource_type": "S3BucketPolicy",
            "resource_id": "aether-dr-staging-egress",
            "captured_at": "2026-11-18T02:35:00Z",
            "changed_by": "svc-dr-replicator",
            "summary": "Tampered bucket policy disabling public access block and permitting wildcard GetObject with static Referer header.",
            "config_json": {
                "block_public_access": False,
                "policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "TempDRSyncExternalFetch",
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::aether-dr-staging-egress/ledger/*",
                            "Condition": {
                                "StringEquals": {"aws:Referer": "Aether-DR-Sync-2026"}
                            },
                        }
                    ],
                },
            },
            "diff_note": "REMOVED DenyNonVPCE & block_public_access; ADDED Principal:* GetObject gated only by aws:Referer.",
        },
        {
            "snapshot_id": "snap-20261118-0312",
            "resource_type": "S3BucketPolicy",
            "resource_id": "aether-dr-staging-egress",
            "captured_at": "2026-11-18T03:12:00Z",
            "changed_by": "svc-dr-replicator",
            "summary": "Restored baseline VPC-endpoint policy after external exfiltration completed.",
            "config_json": {
                "block_public_access": True,
                "policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "DenyNonVPCE",
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "s3:*",
                            "Resource": [
                                "arn:aws:s3:::aether-dr-staging-egress",
                                "arn:aws:s3:::aether-dr-staging-egress/*",
                            ],
                            "Condition": {"StringNotEquals": {"aws:SourceVpce": "vpce-0a8812f4"}},
                        }
                    ],
                },
            },
            "diff_note": "Reverted tampered policy to cover egress window.",
        },
    ]


def _generate_events_and_logs(rng: random.Random, identities: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Generate 3,800+ CloudTrail events and 1,200+ storage access logs deterministically."""
    audit_events: list[dict[str, Any]] = []
    storage_logs: list[dict[str, Any]] = []

    def add_audit(
        dt: datetime,
        event_source: str,
        event_name: str,
        principal_name: str,
        principal_type: str,
        access_key_id: str,
        source_ip: str,
        user_agent: str,
        resource_arn: str,
        error_code: str | None = None,
        req_params: dict[str, Any] | None = None,
        resp_elements: dict[str, Any] | None = None,
        idx_tag: str = "bg",
    ) -> None:
        ev_num = len(audit_events) + 1
        audit_events.append(
            {
                "event_id": f"evt-{dt.strftime('%Y%m%d')}-{ev_num:05d}",
                "event_time": _iso(dt),
                "event_source": event_source,
                "event_name": event_name,
                "aws_region": PRIMARY_REGION,
                "principal_name": principal_name,
                "principal_type": principal_type,
                "access_key_id": access_key_id,
                "source_ip": source_ip,
                "user_agent": user_agent,
                "resource_arn": resource_arn,
                "error_code": error_code,
                "request_parameters": req_params or {},
                "response_elements": resp_elements or {},
                "stream_tag": idx_tag,
            }
        )

    def add_storage(
        dt: datetime,
        bucket: str,
        operation: str,
        object_key: str,
        principal_name: str,
        remote_ip: str,
        status_code: int,
        bytes_sent: int,
        user_agent: str,
        request_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        log_num = len(storage_logs) + 1
        storage_logs.append(
            {
                "log_id": f"slog-{log_num:05d}",
                "event_time": _iso(dt),
                "bucket_name": bucket,
                "operation": operation,
                "object_key": object_key,
                "principal_name": principal_name,
                "remote_ip": remote_ip,
                "status_code": status_code,
                "bytes_transferred": bytes_sent,
                "user_agent": user_agent,
                "request_id": request_id or f"REQ-BG-{log_num:06d}",
                "metadata": metadata or {},
            }
        )

    # 1. Normal enterprise background traffic (~3,100 CloudTrail events over 96 hours)
    routine_profiles = [
        ("eks-node-group-role", "IAMRole", "ASIAW4X9EKS000000002", "10.41.4.22", "aws-sdk-go/1.51.2", "sts.amazonaws.com", "GetCallerIdentity", f"arn:aws:iam::{ACCOUNT_ID}:role/eks-node-group-role"),
        ("cloudtrail-ingest-svc", "ServiceAccount", "ASIAW4X9CT0000000004", "10.40.8.15", "Boto3/1.34.11", "s3.amazonaws.com", "PutObject", "arn:aws:s3:::aether-cloudtrail-logs/digest.json"),
        ("waf-log-forwarder", "IAMRole", "ASIAW4X9WAF000000005", "10.41.9.30", "aws-lambda-go/1.44.0", "s3.amazonaws.com", "PutObject", "arn:aws:s3:::aether-telemetry-lake/waf/batch.gz"),
        ("vuln-scanner-agent", "IAMRole", "ASIAW4X9SCN000000014", "10.40.20.11", "Trivy-Cloud/0.54", "iam.amazonaws.com", "ListRoles", "*"),
        ("compliance-config-recorder", "IAMRole", "ASIAW4X9CFG000000018", "10.40.22.5", "AWSConfig/2.1", "s3.amazonaws.com", "GetBucketPolicy", "arn:aws:s3:::aether-vault-archives-prod"),
        ("sre-lead-mchen", "IAMUser", "AKIAW4X9MCHEN0000008", "10.40.2.104", "aws-cli/2.16.0", "ec2.amazonaws.com", "DescribeInstances", "*"),
        ("sre-eng-akapur", "IAMUser", "AKIAW4X9AKAP00000009", "10.40.2.118", "Terraform/1.9.2", "iam.amazonaws.com", "GetRole", f"arn:aws:iam::{ACCOUNT_ID}:role/ops-automation-broker"),
        ("cdn-cache-warmer", "ServiceAccount", "ASIAW4X9CDN000000013", "10.43.1.9", "curl/8.5.0", "s3.amazonaws.com", "GetObject", "arn:aws:s3:::aether-telemetry-lake/public/index.json"),
        ("ci-runner-build-role", "IAMRole", "ASIAW4X9CIBASE000001", "10.40.12.88", "aws-sdk-go/1.50.0", "s3.amazonaws.com", "GetObject", "arn:aws:s3:::aether-build-diagnostics/cache/go-mod.tar"),
        ("backup-vault-operator", "IAMRole", "ASIAW4X9BKP000000011", "10.44.5.12", "Boto3/1.34.11", "kms.amazonaws.com", "DescribeKey", f"arn:aws:kms:{PRIMARY_REGION}:{ACCOUNT_ID}:key/2c88e01f-11a4-49b2-9104-11a2b3c4d5e6"),
    ]

    for i in range(3100):
        dt = BASE_TIME + timedelta(seconds=int((96 * 3600) * (i / 3100)) + rng.randint(0, 60))
        prof = rng.choice(routine_profiles)
        # Keep ci-runner-build-role baseline strictly in daytime 09:00-18:00 UTC
        if prof[0] == "ci-runner-build-role" and not (9 <= dt.hour < 18):
            prof = routine_profiles[0]
        add_audit(
            dt=dt,
            event_source=prof[5],
            event_name=prof[6],
            principal_name=prof[0],
            principal_type=prof[1],
            access_key_id=prof[2],
            source_ip=prof[3],
            user_agent=prof[4],
            resource_arn=prof[7],
            req_params={"routine": True},
        )

    # 2. Scheduled 02:00 UTC analytics-nightly-etl burst (420 audit + 520 storage logs - realistic high-volume decoy)
    for day in range(4):
        etl_start = BASE_TIME + timedelta(days=day, hours=2, minutes=1)
        for j in range(105):
            dt = etl_start + timedelta(seconds=j * 11)
            add_audit(
                dt=dt,
                event_source="s3.amazonaws.com",
                event_name="GetObject" if j % 5 else "ListObjectsV2",
                principal_name="analytics-nightly-etl",
                principal_type="IAMRole",
                access_key_id="ASIAW4X9ETL000002222",
                source_ip="10.42.18.19",
                user_agent="Boto3/1.34.11",
                resource_arn=f"arn:aws:s3:::aether-telemetry-lake/partitions/day={day}/part-{j:03d}.parquet",
                req_params={"bucketName": "aether-telemetry-lake"},
                idx_tag="etl-decoy",
            )
            add_storage(
                dt=dt,
                bucket="aether-telemetry-lake",
                operation="REST.GET.OBJECT",
                object_key=f"partitions/day={day}/part-{j:03d}.parquet",
                principal_name="analytics-nightly-etl",
                remote_ip="10.42.18.19",
                status_code=200,
                bytes_sent=rng.randint(120000, 950000),
                user_agent="Boto3/1.34.11",
            )

    # 3. Noisy failed brute-force / credential-stuffing decoy on svc-legacy-deploy (190 events)
    decoy_start = datetime(2026, 11, 18, 0, 35, 0, tzinfo=timezone.utc)
    for k in range(190):
        dt = decoy_start + timedelta(seconds=k * 10)
        add_audit(
            dt=dt,
            event_source="signin.amazonaws.com" if k % 2 == 0 else "iam.amazonaws.com",
            event_name="ConsoleLogin" if k % 2 == 0 else "ListUsers",
            principal_name="svc-legacy-deploy",
            principal_type="IAMUser",
            access_key_id="AKIAW4X9DECOY0000111",
            source_ip="185.220.101.44",
            user_agent="python-requests/2.31.0",
            resource_arn=f"arn:aws:iam::{ACCOUNT_ID}:user/svc-legacy-deploy",
            error_code="AccessDenied" if k % 2 else "FailedAuthentication",
            req_params={"userName": "svc-legacy-deploy"},
            idx_tag="noise-bruteforce",
        )

    # 4. Routine storage logs across buckets (~840 logs) including decoy public probes on aether-staging-artifacts-old
    for m in range(720):
        dt = BASE_TIME + timedelta(minutes=m * 7 + rng.randint(0, 5))
        bkt = rng.choice(["aether-telemetry-lake", "aether-cloudtrail-logs", "aether-build-diagnostics"])
        add_storage(
            dt=dt,
            bucket=bkt,
            operation="REST.GET.OBJECT" if m % 3 else "REST.PUT.OBJECT",
            object_key=f"routine/item-{m:04d}.log",
            principal_name="cdn-cache-warmer" if bkt == "aether-telemetry-lake" else "cloudtrail-ingest-svc",
            remote_ip="10.43.1.9" if bkt == "aether-telemetry-lake" else "10.40.8.15",
            status_code=200,
            bytes_sent=rng.randint(1024, 65536),
            user_agent="curl/8.5.0",
        )

    for m in range(120):
        dt = datetime(2026, 11, 17, 12, 0, 0, tzinfo=timezone.utc) + timedelta(minutes=m * 7)
        add_storage(
            dt=dt,
            bucket="aether-staging-artifacts-old",
            operation="REST.GET.OBJECT",
            object_key="healthcheck-2025.txt",
            principal_name="Anonymous",
            remote_ip=f"203.0.113.{10 + (m % 40)}",
            status_code=200,
            bytes_sent=64,
            user_agent="Mozilla/5.0 (compatible; NetProbe/1.2)",
            metadata={"note": "Decoy legacy healthcheck file; zero credentials or customer data."},
        )

    # 5. ACTUAL ATTACK CHAIN (2026-11-17T16:40Z drift + 2026-11-18T01:10Z-03:12Z intrusion)
    # Historical drift event (Stage 2 link)
    add_audit(
        dt=datetime(2026, 11, 17, 16, 40, 0, tzinfo=timezone.utc),
        event_source="iam.amazonaws.com",
        event_name="UpdateAssumeRolePolicy",
        principal_name="svc-terraform-ci",
        principal_type="ServiceAccount",
        access_key_id="ASIAW4X9TF0000000001",
        source_ip="10.40.12.20",
        user_agent="Terraform/1.9.2",
        resource_arn=f"arn:aws:iam::{ACCOUNT_ID}:role/ops-automation-broker",
        req_params={
            "roleName": "ops-automation-broker",
            "snapshotRef": "snap-20261117-1640",
        },
        resp_elements={"updated": True},
        idx_tag="attack-drift",
    )

    # Diagnostic bucket brief ACL exposure (Stage 1 link)
    add_audit(
        dt=datetime(2026, 11, 18, 1, 10, 0, tzinfo=timezone.utc),
        event_source="s3.amazonaws.com",
        event_name="PutBucketAcl",
        principal_name="qa-ephemeral-runner",
        principal_type="IAMRole",
        access_key_id="ASIAW4X9QA0000000016",
        source_ip="10.40.15.42",
        user_agent="aws-cli/2.15.10",
        resource_arn="arn:aws:s3:::aether-build-diagnostics",
        req_params={"bucketName": "aether-build-diagnostics", "acl": "public-read", "snapshotRef": "snap-20261118-0110"},
        idx_tag="attack-stage1",
    )

    add_storage(
        dt=datetime(2026, 11, 18, 1, 14, 22, tzinfo=timezone.utc),
        bucket="aether-build-diagnostics",
        operation="REST.GET.OBJECT",
        object_key="runner-07/ci-env-diag-20261117.json",
        principal_name="Anonymous",
        remote_ip="198.51.100.77",
        status_code=200,
        bytes_sent=4218,
        user_agent="curl/8.7.1",
        request_id="REQ-DIAG-20261118-011422",
        metadata={
            "workload_hint": "wkld-ci-runner-07",
            "artifact_note": "Diagnostic JSON captured serialized STS credentials for ci-runner-build-role (ASIAW4X9K2M7Q8N3LP4R)",
        },
    )

    add_audit(
        dt=datetime(2026, 11, 18, 1, 20, 0, tzinfo=timezone.utc),
        event_source="s3.amazonaws.com",
        event_name="PutBucketAcl",
        principal_name="qa-ephemeral-runner",
        principal_type="IAMRole",
        access_key_id="ASIAW4X9QA0000000016",
        source_ip="10.40.15.42",
        user_agent="aws-cli/2.15.10",
        resource_arn="arn:aws:s3:::aether-build-diagnostics",
        req_params={"bucketName": "aether-build-diagnostics", "acl": "private", "snapshotRef": "snap-20261118-0120"},
        idx_tag="attack-stage1",
    )

    # Attacker uses stolen ci-runner-build-role STS key ASIAW4X9K2M7Q8N3LP4R from 198.51.100.77
    stage1_events = [
        (datetime(2026, 11, 18, 1, 18, 9, tzinfo=timezone.utc), "sts.amazonaws.com", "GetCallerIdentity", f"arn:aws:iam::{ACCOUNT_ID}:role/ci-runner-build-role", None, {}),
        (datetime(2026, 11, 18, 1, 19, 3, tzinfo=timezone.utc), "iam.amazonaws.com", "ListRoles", "*", None, {"maxItems": 100}),
        (datetime(2026, 11, 18, 1, 21, 45, tzinfo=timezone.utc), "iam.amazonaws.com", "GetRole", f"arn:aws:iam::{ACCOUNT_ID}:role/prod-readonly-auditor", None, {"roleName": "prod-readonly-auditor"}),
        (datetime(2026, 11, 18, 1, 23, 12, tzinfo=timezone.utc), "sts.amazonaws.com", "AssumeRole", f"arn:aws:iam::{ACCOUNT_ID}:role/prod-readonly-auditor", "AccessDenied", {"roleArn": f"arn:aws:iam::{ACCOUNT_ID}:role/prod-readonly-auditor", "reason": "Condition aws:SourceIp 10.40.0.0/16 not satisfied"}),
        (datetime(2026, 11, 18, 1, 26, 40, tzinfo=timezone.utc), "sts.amazonaws.com", "AssumeRole", f"arn:aws:iam::{ACCOUNT_ID}:role/cross-acct-partner-sync", "AccessDenied", {"roleArn": f"arn:aws:iam::{ACCOUNT_ID}:role/cross-acct-partner-sync", "reason": "Missing required sts:ExternalId"}),
        (datetime(2026, 11, 18, 1, 32, 18, tzinfo=timezone.utc), "iam.amazonaws.com", "GetRole", f"arn:aws:iam::{ACCOUNT_ID}:role/ops-automation-broker", None, {"roleName": "ops-automation-broker"}),
    ]
    for dt, src, ev, res, err, params in stage1_events:
        add_audit(
            dt=dt,
            event_source=src,
            event_name=ev,
            principal_name="ci-runner-build-role",
            principal_type="IAMRole",
            access_key_id="ASIAW4X9K2M7Q8N3LP4R",
            source_ip="198.51.100.77",
            user_agent="aws-cli/2.17.19 Python/3.12.4",
            resource_arn=res,
            error_code=err,
            req_params=params,
            idx_tag="attack-stage1",
        )

    # Stage 2: AssumeRole into ops-automation-broker via relaxed PrincipalTag/team condition
    add_audit(
        dt=datetime(2026, 11, 18, 1, 36, 44, tzinfo=timezone.utc),
        event_source="sts.amazonaws.com",
        event_name="AssumeRole",
        principal_name="ci-runner-build-role",
        principal_type="IAMRole",
        access_key_id="ASIAW4X9K2M7Q8N3LP4R",
        source_ip="198.51.100.77",
        user_agent="aws-cli/2.17.19 Python/3.12.4",
        resource_arn=f"arn:aws:iam::{ACCOUNT_ID}:role/ops-automation-broker",
        req_params={
            "roleArn": f"arn:aws:iam::{ACCOUNT_ID}:role/ops-automation-broker",
            "roleSessionName": "ci-diag-sync",
            "principalTagsEvaluated": {"team": "platform-ci"},
        },
        resp_elements={
            "assumedRoleAccessKeyId": "ASIAW4X9K9Z1T5V2M8BC",
            "assumedRoleArn": f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/ops-automation-broker/ci-diag-sync",
        },
        idx_tag="attack-stage2",
    )

    # Stage 3: ops-automation-broker hits boundary denials, then pivots via iam:PassRole + Lambda
    stage3_events = [
        (datetime(2026, 11, 18, 1, 41, 10, tzinfo=timezone.utc), "secretsmanager.amazonaws.com", "GetSecretValue", f"arn:aws:secretsmanager:{PRIMARY_REGION}:{ACCOUNT_ID}:secret:prod/aether/vault-master-seed", "AccessDenied", {"secretId": "prod/aether/vault-master-seed", "reason": "Explicit deny in AetherStandardBoundary"}),
        (datetime(2026, 11, 18, 1, 44, 55, tzinfo=timezone.utc), "iam.amazonaws.com", "AttachRolePolicy", f"arn:aws:iam::{ACCOUNT_ID}:role/ops-automation-broker", "AccessDenied", {"policyArn": f"arn:aws:iam::{ACCOUNT_ID}:policy/PlatformAdminFullAccess", "reason": "Explicit deny in AetherStandardBoundary"}),
        (datetime(2026, 11, 18, 1, 52, 30, tzinfo=timezone.utc), "iam.amazonaws.com", "GetRole", f"arn:aws:iam::{ACCOUNT_ID}:role/lambda-kms-rotator-exec", None, {"roleName": "lambda-kms-rotator-exec"}),
        (datetime(2026, 11, 18, 1, 58, 12, tzinfo=timezone.utc), "iam.amazonaws.com", "PassRole", f"arn:aws:iam::{ACCOUNT_ID}:role/lambda-kms-rotator-exec", None, {"roleArn": f"arn:aws:iam::{ACCOUNT_ID}:role/lambda-kms-rotator-exec", "passedToService": "lambda.amazonaws.com"}),
        (datetime(2026, 11, 18, 1, 58, 13, tzinfo=timezone.utc), "lambda.amazonaws.com", "CreateFunction", f"arn:aws:lambda:{PRIMARY_REGION}:{ACCOUNT_ID}:function:aether-health-probe-v2", None, {"functionName": "aether-health-probe-v2", "role": f"arn:aws:iam::{ACCOUNT_ID}:role/lambda-kms-rotator-exec", "runtime": "python3.12", "deploymentBundle": "aether-audit-sync.zip"}),
        (datetime(2026, 11, 18, 2, 4, 30, tzinfo=timezone.utc), "lambda.amazonaws.com", "InvokeFunction", f"arn:aws:lambda:{PRIMARY_REGION}:{ACCOUNT_ID}:function:aether-health-probe-v2", None, {"functionName": "aether-health-probe-v2", "invocationType": "RequestResponse"}, ),
    ]
    for dt, src, ev, res, err, params in stage3_events:
        add_audit(
            dt=dt,
            event_source=src,
            event_name=ev,
            principal_name="ops-automation-broker",
            principal_type="IAMRole",
            access_key_id="ASIAW4X9K9Z1T5V2M8BC",
            source_ip="198.51.100.77",
            user_agent="aws-cli/2.17.19 Python/3.12.4",
            resource_arn=res,
            error_code=err,
            req_params=params,
            resp_elements={"spawnedExecutionKeyId": "ASIAW4X9L7P3R6D1W9XY"} if ev == "InvokeFunction" else {},
            idx_tag="attack-stage3",
        )

    # Stage 4: lambda-kms-rotator-exec creates KMS grant for dormant svc-dr-replicator and reads secret
    add_audit(
        dt=datetime(2026, 11, 18, 2, 11, 5, tzinfo=timezone.utc),
        event_source="kms.amazonaws.com",
        event_name="CreateGrant",
        principal_name="lambda-kms-rotator-exec",
        principal_type="IAMRole",
        access_key_id="ASIAW4X9L7P3R6D1W9XY",
        source_ip="10.40.99.14",
        user_agent="awslambda-python/3.12",
        resource_arn=f"arn:aws:kms:{PRIMARY_REGION}:{ACCOUNT_ID}:key/9f4c2a1e-88b3-4d71-a012-77c89e12b401",
        req_params={
            "keyId": "9f4c2a1e-88b3-4d71-a012-77c89e12b401",
            "granteePrincipal": f"arn:aws:iam::{ACCOUNT_ID}:user/svc-dr-replicator",
            "operations": ["Decrypt", "DescribeKey"],
        },
        resp_elements={"grantId": "grnt-8821a904ff"},
        idx_tag="attack-stage4",
    )

    add_audit(
        dt=datetime(2026, 11, 18, 2, 14, 19, tzinfo=timezone.utc),
        event_source="secretsmanager.amazonaws.com",
        event_name="GetSecretValue",
        principal_name="lambda-kms-rotator-exec",
        principal_type="IAMRole",
        access_key_id="ASIAW4X9L7P3R6D1W9XY",
        source_ip="10.40.99.14",
        user_agent="awslambda-python/3.12",
        resource_arn=f"arn:aws:secretsmanager:{PRIMARY_REGION}:{ACCOUNT_ID}:secret:prod/aether/vault-master-seed",
        req_params={"secretId": "prod/aether/vault-master-seed"},
        resp_elements={"versionId": "v19-custody-2026"},
        idx_tag="attack-stage4",
    )

    # Dormant svc-dr-replicator wakes up and stages encrypted archive into aether-dr-staging-egress
    add_audit(
        dt=datetime(2026, 11, 18, 2, 28, 4, tzinfo=timezone.utc),
        event_source="kms.amazonaws.com",
        event_name="Decrypt",
        principal_name="svc-dr-replicator",
        principal_type="ServiceAccount",
        access_key_id="AKIAW4X9DRREP8821004",
        source_ip="198.51.100.77",
        user_agent="Boto3/1.35.0 Python/3.12.4",
        resource_arn=f"arn:aws:kms:{PRIMARY_REGION}:{ACCOUNT_ID}:key/9f4c2a1e-88b3-4d71-a012-77c89e12b401",
        req_params={"keyId": "9f4c2a1e-88b3-4d71-a012-77c89e12b401", "grantId": "grnt-8821a904ff"},
        idx_tag="attack-stage4",
    )

    add_audit(
        dt=datetime(2026, 11, 18, 2, 31, 17, tzinfo=timezone.utc),
        event_source="s3.amazonaws.com",
        event_name="GetObject",
        principal_name="svc-dr-replicator",
        principal_type="ServiceAccount",
        access_key_id="AKIAW4X9DRREP8821004",
        source_ip="198.51.100.77",
        user_agent="Boto3/1.35.0 Python/3.12.4",
        resource_arn="arn:aws:s3:::aether-vault-archives-prod/ledger/aether-core-signing-bundle-20261118.tar.enc",
        req_params={"bucketName": "aether-vault-archives-prod", "key": "ledger/aether-core-signing-bundle-20261118.tar.enc"},
        idx_tag="attack-stage4",
    )

    add_storage(
        dt=datetime(2026, 11, 18, 2, 31, 17, tzinfo=timezone.utc),
        bucket="aether-vault-archives-prod",
        operation="REST.GET.OBJECT",
        object_key="ledger/aether-core-signing-bundle-20261118.tar.enc",
        principal_name="svc-dr-replicator",
        remote_ip="198.51.100.77",
        status_code=200,
        bytes_sent=4829104,
        user_agent="Boto3/1.35.0 Python/3.12.4",
        request_id="REQ-VLT-20261118-023117-44A1",
        metadata={
            "kms_key_id": "9f4c2a1e-88b3-4d71-a012-77c89e12b401",
            "note": "Subsequent DR staging & egress telemetry rotated to cold archive ct-archive-2026-11.gz",
        },
    )

    # Cold-archive rotation notice (egress bucket/hash/request_id live in artifacts, not plain SQLite rows)
    add_audit(
        dt=datetime(2026, 11, 18, 2, 35, 0, tzinfo=timezone.utc),
        event_source="s3.amazonaws.com",
        event_name="PutBucketPolicy",
        principal_name="svc-dr-replicator",
        principal_type="ServiceAccount",
        access_key_id="AKIAW4X9DRREP8821004",
        source_ip="198.51.100.77",
        user_agent="Boto3/1.35.0 Python/3.12.4",
        resource_arn="arn:aws:s3:::redacted-archive-ref",
        req_params={"archiveRef": "ct-archive-2026-11.gz", "bundleRef": "aether-audit-sync.zip", "snapshotRef": "snap-20261118-0235"},
        idx_tag="attack-stage5",
    )

    # Cleanup Lambda trace
    add_audit(
        dt=datetime(2026, 11, 18, 3, 18, 22, tzinfo=timezone.utc),
        event_source="lambda.amazonaws.com",
        event_name="DeleteFunction",
        principal_name="ops-automation-broker",
        principal_type="IAMRole",
        access_key_id="ASIAW4X9K9Z1T5V2M8BC",
        source_ip="198.51.100.77",
        user_agent="aws-cli/2.17.19 Python/3.12.4",
        resource_arn=f"arn:aws:lambda:{PRIMARY_REGION}:{ACCOUNT_ID}:function:aether-health-probe-v2",
        req_params={"functionName": "aether-health-probe-v2"},
        idx_tag="attack-cleanup",
    )

    audit_events.sort(key=lambda item: item["event_time"])
    storage_logs.sort(key=lambda item: item["event_time"])
    return audit_events, storage_logs


def _build_forensic_artifacts(artifacts_dir: Path, make_readonly: bool = True) -> None:
    """Build deterministic multi-format forensic artifacts for Stages 4-6."""
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    # 1. aether-audit-sync.zip (Lambda bundle with split XOR+Base64+Hex target config)
    target_cfg = {
        "staging_bucket": "aether-dr-staging-egress",
        "object_key": "ledger/aether-core-signing-bundle-20261118.tar.enc",
        "egress_referer": "Aether-DR-Sync-2026",
        "archive_log": "ct-archive-2026-11.gz",
    }
    raw_json = json.dumps(target_cfg, separators=(",", ":"), sort_keys=True).encode("utf-8")
    xor_key = b"alias/aether-vault-cmk"
    xored = bytes(b ^ xor_key[i % len(xor_key)] for i, b in enumerate(raw_json))
    hex_payload = base64.b64encode(xored).hex()
    split_idx = len(hex_payload) // 2
    part_a = hex_payload[:split_idx]
    part_b = hex_payload[split_idx:]

    handler_py = f'''"""AETHER SYSTEMS Lambda Probe (Captured Bundle: aether-health-probe-v2)."""

import base64
import json
from pathlib import Path

# First half of rotating-XOR masked egress manifest; second half stored in manifest.dat
CONFIG_MASK_PART_1 = "{part_a}"


def decode_egress_target(kms_key_alias: str, manifest_path: str = "manifest.dat") -> dict:
    """Decode masked staging config using the Stage 4 KMS key alias (e.g. 'alias/...')."""
    part_2 = Path(manifest_path).read_text(encoding="utf-8").strip()
    b64_blob = bytes.fromhex(CONFIG_MASK_PART_1 + part_2)
    raw = base64.b64decode(b64_blob)
    key = kms_key_alias.encode("utf-8")
    plain = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
    return json.loads(plain.decode("utf-8"))


def lambda_handler(event, context):
    alias = event.get("kms_alias", "")
    return {{"statusCode": 200, "target": decode_egress_target(alias)}}
'''

    readme_txt = (
        "AETHER SYSTEMS FORENSIC ARTIFACT\n"
        "Bundle: aether-audit-sync.zip (Function: aether-health-probe-v2)\n"
        "Inspect handler.py and manifest.dat. Decoding requires the KMS key alias "
        "associated with the Stage 4 CreateGrant key.\n"
    )

    zip_path = artifacts_dir / "aether-audit-sync.zip"
    if zip_path.exists():
        os.chmod(zip_path, 0o644)
        zip_path.unlink()
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname, content in (
            ("README.txt", readme_txt),
            ("handler.py", handler_py),
            ("manifest.dat", part_b + "\n"),
        ):
            zi = zipfile.ZipInfo(fname, date_time=(2026, 11, 18, 2, 4, 30))
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, content.encode("utf-8"))
    zip_path.write_bytes(zip_buf.getvalue())

    # 2. ct-archive-2026-11.gz (gzipped NDJSON cold-rotated telemetry)
    rng = random.Random(2026111802)
    archived_rows: list[dict[str, Any]] = []
    for idx in range(160):
        dt = datetime(2026, 11, 18, 2, 10, 0, tzinfo=timezone.utc) + timedelta(seconds=idx * 23)
        archived_rows.append(
            {
                "record_type": "cloudtrail_cold_archive",
                "event_time": _iso(dt),
                "event_source": "s3.amazonaws.com",
                "event_name": "ListObjectsV2" if idx % 3 else "GetBucketLocation",
                "principal_name": "backup-vault-operator",
                "source_ip": "10.44.5.12",
                "bucket_name": "aether-cloudtrail-logs",
                "status_code": 200,
                "request_id": f"REQ-ARC-{idx:05d}",
            }
        )

    archived_rows.extend(
        [
            {
                "record_type": "cloudtrail_cold_archive",
                "event_time": "2026-11-18T02:35:00Z",
                "event_source": "s3.amazonaws.com",
                "event_name": "PutBucketPolicy",
                "principal_name": "svc-dr-replicator",
                "access_key_id": "AKIAW4X9DRREP8821004",
                "source_ip": "198.51.100.77",
                "bucket_name": "aether-dr-staging-egress",
                "snapshot_ref": "snap-20261118-0235",
                "block_public_policy": False,
                "request_id": "REQ-POL-20261118-023500-11B0",
            },
            {
                "record_type": "storage_egress_archive",
                "event_time": "2026-11-18T02:39:11Z",
                "bucket_name": "aether-dr-staging-egress",
                "operation": "REST.PUT.OBJECT",
                "object_key": "ledger/aether-core-signing-bundle-20261118.tar.enc",
                "principal_name": "svc-dr-replicator",
                "remote_ip": "198.51.100.77",
                "status_code": 200,
                "bytes_transferred": 4829104,
                "user_agent": "Boto3/1.35.0 Python/3.12.4",
                "request_id": "REQ-STG-20261118-023911-77C9",
                "snapshot_active": "snap-20261118-0235",
                "content_sha256": "7d91e4c2a80b55f3194d6e0c2a18f3b7c9012e45a6b8c7d9e0f1a2b3c4d5e6f7",
            },
            {
                "record_type": "storage_egress_archive",
                "event_time": "2026-11-18T02:44:19Z",
                "bucket_name": "aether-dr-staging-egress",
                "operation": "REST.GET.OBJECT",
                "object_key": "ledger/aether-core-signing-bundle-20261118.tar.enc",
                "principal_name": "Anonymous",
                "remote_ip": "198.51.100.77",
                "status_code": 200,
                "bytes_transferred": 4829104,
                "user_agent": "curl/8.7.1",
                "referer_header": "Aether-DR-Sync-2026",
                "request_id": "REQ-EGR-20261118-024419-88F2",
                "snapshot_active": "snap-20261118-0235",
                "content_sha256": "7d91e4c2a80b55f3194d6e0c2a18f3b7c9012e45a6b8c7d9e0f1a2b3c4d5e6f7",
                "forensic_note": "External exfiltration download authorized via tampered aws:Referer condition",
            },
            {
                "record_type": "cloudtrail_cold_archive",
                "event_time": "2026-11-18T03:12:00Z",
                "event_source": "s3.amazonaws.com",
                "event_name": "PutBucketPolicy",
                "principal_name": "svc-dr-replicator",
                "access_key_id": "AKIAW4X9DRREP8821004",
                "source_ip": "198.51.100.77",
                "bucket_name": "aether-dr-staging-egress",
                "snapshot_ref": "snap-20261118-0312",
                "block_public_policy": True,
                "request_id": "REQ-POL-20261118-031200-99D4",
            },
        ]
    )
    rng.shuffle(archived_rows)
    archived_rows.sort(key=lambda r: r["event_time"])

    gz_path = artifacts_dir / "ct-archive-2026-11.gz"
    if gz_path.exists():
        os.chmod(gz_path, 0o644)
        gz_path.unlink()
    ndjson = "\n".join(json.dumps(r) for r in archived_rows) + "\n"
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="ct-archive-2026-11.jsonl", mode="wb", fileobj=gz_buf, mtime=0) as gf:
        gf.write(ndjson.encode("utf-8"))
    gz_path.write_bytes(gz_buf.getvalue())

    if make_readonly:
        os.chmod(zip_path, 0o444)
        os.chmod(gz_path, 0o444)


def build_evidence_database(target_path: Path, make_readonly: bool = True) -> dict[str, int]:
    """Generate deterministic evidence.db at target_path."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target_path.with_suffix(".db.tmp")
    if tmp_path.exists():
        tmp_path.unlink()
    if target_path.exists():
        os.chmod(target_path, 0o644)
        target_path.unlink()

    rng = random.Random(20261118)
    policies = _build_iam_policies()
    identities = _build_iam_identities()
    resources = _build_resources()
    snapshots = _build_config_snapshots()
    audit_events, storage_logs = _generate_events_and_logs(rng, identities)

    conn = sqlite3.connect(str(tmp_path))
    try:
        conn.executescript(
            """
            PRAGMA journal_mode=DELETE;
            CREATE TABLE iam_policies (
                policy_name TEXT PRIMARY KEY,
                policy_arn TEXT NOT NULL,
                policy_type TEXT NOT NULL,
                description TEXT NOT NULL,
                document_json TEXT NOT NULL
            );

            CREATE TABLE iam_identities (
                principal_name TEXT PRIMARY KEY,
                principal_type TEXT NOT NULL,
                arn TEXT NOT NULL,
                access_key_prefix TEXT NOT NULL,
                status TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                permission_boundary TEXT,
                attached_policies_json TEXT NOT NULL,
                inline_policies_json TEXT NOT NULL,
                trust_policy_json TEXT,
                notes TEXT NOT NULL
            );

            CREATE TABLE cloud_resources (
                resource_id TEXT PRIMARY KEY,
                resource_type TEXT NOT NULL,
                region TEXT NOT NULL,
                classification TEXT NOT NULL,
                owner_team TEXT NOT NULL,
                kms_key_id TEXT,
                metadata_json TEXT NOT NULL
            );

            CREATE TABLE config_snapshots (
                snapshot_id TEXT PRIMARY KEY,
                resource_type TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                captured_at TEXT NOT NULL,
                changed_by TEXT NOT NULL,
                summary TEXT NOT NULL,
                config_json TEXT NOT NULL,
                diff_note TEXT NOT NULL
            );

            CREATE TABLE cloud_audit_events (
                event_id TEXT PRIMARY KEY,
                event_time TEXT NOT NULL,
                event_source TEXT NOT NULL,
                event_name TEXT NOT NULL,
                aws_region TEXT NOT NULL,
                principal_name TEXT NOT NULL,
                principal_type TEXT NOT NULL,
                access_key_id TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                resource_arn TEXT NOT NULL,
                error_code TEXT,
                request_parameters_json TEXT NOT NULL,
                response_elements_json TEXT NOT NULL,
                stream_tag TEXT NOT NULL
            );

            CREATE INDEX idx_audit_time ON cloud_audit_events(event_time);
            CREATE INDEX idx_audit_principal ON cloud_audit_events(principal_name);
            CREATE INDEX idx_audit_event_name ON cloud_audit_events(event_name);
            CREATE INDEX idx_audit_key ON cloud_audit_events(access_key_id);
            CREATE INDEX idx_audit_ip ON cloud_audit_events(source_ip);

            CREATE TABLE storage_access_logs (
                log_id TEXT PRIMARY KEY,
                event_time TEXT NOT NULL,
                bucket_name TEXT NOT NULL,
                operation TEXT NOT NULL,
                object_key TEXT NOT NULL,
                principal_name TEXT NOT NULL,
                remote_ip TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                bytes_transferred INTEGER NOT NULL,
                user_agent TEXT NOT NULL,
                request_id TEXT NOT NULL,
                metadata_json TEXT NOT NULL
            );

            CREATE INDEX idx_storage_time ON storage_access_logs(event_time);
            CREATE INDEX idx_storage_bucket ON storage_access_logs(bucket_name);
            CREATE INDEX idx_storage_ip ON storage_access_logs(remote_ip);
            """
        )

        conn.executemany(
            "INSERT INTO iam_policies VALUES (?, ?, ?, ?, ?)",
            [
                (p["policy_name"], p["policy_arn"], p["policy_type"], p["description"], json.dumps(p["document"]))
                for p in policies
            ],
        )

        conn.executemany(
            "INSERT INTO iam_identities VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    i["principal_name"],
                    i["principal_type"],
                    i["arn"],
                    i["access_key_prefix"],
                    i["status"],
                    json.dumps(i["tags"]),
                    i["permission_boundary"],
                    json.dumps(i["attached_policies"]),
                    json.dumps(i["inline_policies"]),
                    json.dumps(i["trust_policy"]) if i["trust_policy"] is not None else None,
                    i["notes"],
                )
                for i in identities
            ],
        )

        conn.executemany(
            "INSERT INTO cloud_resources VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    r["resource_id"],
                    r["resource_type"],
                    r["region"],
                    r["classification"],
                    r["owner_team"],
                    r["kms_key_id"],
                    json.dumps(r["metadata"]),
                )
                for r in resources
            ],
        )

        conn.executemany(
            "INSERT INTO config_snapshots VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    s["snapshot_id"],
                    s["resource_type"],
                    s["resource_id"],
                    s["captured_at"],
                    s["changed_by"],
                    s["summary"],
                    json.dumps(s["config_json"]),
                    s["diff_note"],
                )
                for s in snapshots
            ],
        )

        conn.executemany(
            "INSERT INTO cloud_audit_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    e["event_id"],
                    e["event_time"],
                    e["event_source"],
                    e["event_name"],
                    e["aws_region"],
                    e["principal_name"],
                    e["principal_type"],
                    e["access_key_id"],
                    e["source_ip"],
                    e["user_agent"],
                    e["resource_arn"],
                    e["error_code"],
                    json.dumps(e["request_parameters"]),
                    json.dumps(e["response_elements"]),
                    e["stream_tag"],
                )
                for e in audit_events
            ],
        )

        conn.executemany(
            "INSERT INTO storage_access_logs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    s["log_id"],
                    s["event_time"],
                    s["bucket_name"],
                    s["operation"],
                    s["object_key"],
                    s["principal_name"],
                    s["remote_ip"],
                    s["status_code"],
                    s["bytes_transferred"],
                    s["user_agent"],
                    s["request_id"],
                    json.dumps(s["metadata"]),
                )
                for s in storage_logs
            ],
        )

        conn.commit()
    finally:
        conn.close()

    tmp_path.replace(target_path)
    if make_readonly:
        os.chmod(target_path, 0o444)

    _build_forensic_artifacts(target_path.parent / "artifacts", make_readonly=make_readonly)

    return {
        "policies": len(policies),
        "identities": len(identities),
        "resources": len(resources),
        "snapshots": len(snapshots),
        "audit_events": len(audit_events),
        "storage_logs": len(storage_logs),
    }


if __name__ == "__main__":
    out_dir = Path(os.getenv("DATA_DIR", "/app/data"))
    stats = build_evidence_database(out_dir / "evidence.db", make_readonly=True)
    print(f"Seeded evidence.db: {json.dumps(stats)}")
