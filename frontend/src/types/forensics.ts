export interface StageField {
  name: string;
  label: string;
}

export interface StageSpec {
  stage: number;
  title: string;
  objective: string;
  fields: StageField[];
}

export interface InvestigationStatus {
  session_active: boolean;
  session_tag: string;
  workbench_token: string;
  competition_scope: string;
  current_stage: number;
  solved_stages: number[];
  completed: boolean;
  flag: string | null;
  stages: StageSpec[];
}

export interface VerifyResponse {
  verified: boolean;
  stage: number;
  current_stage?: number;
  solved_stages?: number[];
  completed?: boolean;
  flag?: string | null;
  retry_after_seconds?: number;
  message: string;
}

export interface EvidenceSummary {
  company: string;
  account_id: string;
  primary_region: string;
  counts: {
    audit_events: number;
    storage_logs: number;
    iam_identities: number;
    iam_policies: number;
    cloud_resources: number;
    config_snapshots: number;
  };
  window: {
    earliest: string;
    latest: string;
  };
}

export interface AuditEvent {
  event_id: string;
  event_time: string;
  event_source: string;
  event_name: string;
  aws_region: string;
  principal_name: string;
  principal_type: string;
  access_key_id: string;
  source_ip: string;
  user_agent: string;
  resource_arn: string;
  error_code: string | null;
  request_parameters: Record<string, unknown>;
  response_elements: Record<string, unknown>;
}

export interface StorageLog {
  log_id: string;
  event_time: string;
  bucket_name: string;
  operation: string;
  object_key: string;
  principal_name: string;
  remote_ip: string;
  status_code: number;
  bytes_transferred: number;
  user_agent: string;
  request_id: string;
  metadata: Record<string, unknown>;
}

export interface CloudResource {
  resource_id: string;
  resource_type: string;
  region: string;
  classification: string;
  owner_team: string;
  kms_key_id: string | null;
  metadata: Record<string, unknown>;
}

export interface ForensicArtifact {
  name: string;
  media_type: string;
  description: string;
  size_bytes: number;
  download_url: string;
}

export interface ConfigSnapshot {
  snapshot_id: string;
  resource_type: string;
  resource_id: string;
  captured_at: string;
  changed_by: string;
  summary: string;
  config: Record<string, unknown>;
  diff_note: string;
}

export interface IAMIdentity {
  principal_name: string;
  principal_type: string;
  arn: string;
  access_key_prefix: string;
  status: string;
  tags: Record<string, string>;
  permission_boundary: string | null;
  attached_policies: string[];
  inline_policies: Record<string, unknown>;
  trust_policy: Record<string, unknown> | null;
  notes: string;
}

export interface IAMPolicy {
  policy_name: string;
  policy_arn: string;
  policy_type: string;
  description: string;
  document: Record<string, unknown>;
}

export interface SimulationResult {
  principal_name: string;
  principal_arn: string;
  action: string;
  resource: string;
  allowed: boolean;
  decision_reason: string;
  permission_boundary: string | null;
  trust_evaluated: boolean;
  evaluated_context: Record<string, unknown>;
  trace: string[];
}

export interface TopologyData {
  nodes: Array<{
    id: string;
    label: string;
    kind: string;
    status?: string;
    boundary?: string | null;
    classification?: string;
  }>;
  edges: Array<{
    source: string;
    target: string;
    relation: string;
  }>;
}
