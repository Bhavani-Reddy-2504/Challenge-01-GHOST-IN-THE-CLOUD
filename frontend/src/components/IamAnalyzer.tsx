import { useEffect, useState } from "react";
import { GitCompare, Play, ShieldAlert } from "lucide-react";
import { forensicsApi } from "../api/client";
import type { ConfigSnapshot, IAMIdentity, IAMPolicy, SimulationResult } from "../types/forensics";

export function IamAnalyzer() {
  const [identities, setIdentities] = useState<IAMIdentity[]>([]);
  const [policies, setPolicies] = useState<IAMPolicy[]>([]);
  const [snapshots, setSnapshots] = useState<ConfigSnapshot[]>([]);
  const [selectedIdentity, setSelectedIdentity] = useState<IAMIdentity | null>(null);
  const [search, setSearch] = useState("");
  const [subTab, setSubTab] = useState<"directory" | "snapshots" | "simulator">("directory");

  // Simulator state
  const [simPrincipal, setSimPrincipal] = useState("ci-runner-build-role");
  const [simAction, setSimAction] = useState("sts:AssumeRole");
  const [simResource, setSimResource] = useState("arn:aws:iam::492018473920:role/ops-automation-broker");
  const [simContextJson, setSimContextJson] = useState('{\n  "aws:SourceIp": "198.51.100.77"\n}');
  const [simResult, setSimResult] = useState<SimulationResult | null>(null);
  const [simError, setSimError] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      const [idRes, polRes, snapRes] = await Promise.all([
        forensicsApi.getIdentities(),
        forensicsApi.getPolicies(),
        forensicsApi.getSnapshots(),
      ]);
      setIdentities(idRes.items);
      setPolicies(polRes.items);
      setSnapshots(snapRes.items);
      if (idRes.items.length > 0) {
        setSelectedIdentity(idRes.items[0]);
      }
    })();
  }, []);

  const filteredIdentities = identities.filter(
    (i) =>
      !search ||
      i.principal_name.toLowerCase().includes(search.toLowerCase()) ||
      i.notes.toLowerCase().includes(search.toLowerCase())
  );

  const policyMap = new Map(policies.map((p) => [p.policy_name, p]));

  const runSimulation = async (e: React.FormEvent) => {
    e.preventDefault();
    setSimError(null);
    try {
      const parsedCtx = simContextJson.trim() ? (JSON.parse(simContextJson) as Record<string, unknown>) : {};
      const res = await forensicsApi.simulateIam({
        principal_name: simPrincipal,
        action: simAction,
        resource: simResource,
        context: parsedCtx,
      });
      setSimResult(res);
    } catch (err) {
      setSimError(err instanceof Error ? err.message : "Simulation error");
    }
  };

  return (
    <div className="panel">
      <div className="panel-header">
        <div className="panel-title">
          <ShieldAlert size={15} />
          IAM Policies, Trust Boundaries & Configuration Drift
        </div>
        <div style={{ display: "flex", gap: 6 }}>
          <button
            className={`btn ${subTab === "directory" ? "btn-primary" : ""}`}
            onClick={() => setSubTab("directory")}
          >
            Identities & Policies ({identities.length})
          </button>
          <button
            className={`btn ${subTab === "snapshots" ? "btn-primary" : ""}`}
            onClick={() => setSubTab("snapshots")}
          >
            <GitCompare size={13} /> Config Snapshots ({snapshots.length})
          </button>
          <button
            className={`btn ${subTab === "simulator" ? "btn-primary" : ""}`}
            onClick={() => setSubTab("simulator")}
          >
            <Play size={13} /> IAM Simulator
          </button>
        </div>
      </div>

      <div className="panel-body">
        {subTab === "directory" && (
          <div className="split-2">
            <div>
              <input
                className="input"
                style={{ width: "100%", marginBottom: 10 }}
                placeholder="Filter identities..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <div className="table-wrap" style={{ maxHeight: 540, overflowY: "auto" }}>
                <table>
                  <thead>
                    <tr>
                      <th>Principal</th>
                      <th>Type</th>
                      <th>Boundary</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredIdentities.map((id) => (
                      <tr
                        key={id.principal_name}
                        className="clickable"
                        onClick={() => setSelectedIdentity(id)}
                        style={{
                          background:
                            selectedIdentity?.principal_name === id.principal_name
                              ? "rgba(34, 211, 238, 0.08)"
                              : undefined,
                        }}
                      >
                        <td>
                          <div className="mono" style={{ fontWeight: 600 }}>{id.principal_name}</div>
                          <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{id.status}</div>
                        </td>
                        <td>{id.principal_type}</td>
                        <td className="mono" style={{ fontSize: 11 }}>
                          {id.permission_boundary ?? <span style={{ color: "var(--accent-amber)" }}>None</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div>
              {selectedIdentity && (
                <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                  <div className="stat-card">
                    <div className="mono" style={{ fontSize: 14, fontWeight: 700, color: "var(--accent-cyan)" }}>
                      {selectedIdentity.arn}
                    </div>
                    <p style={{ margin: "6px 0", color: "var(--text-secondary)" }}>
                      {selectedIdentity.notes}
                    </p>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      <span className="pill">Key Prefix: <code className="mono">{selectedIdentity.access_key_prefix}</code></span>
                      {Object.entries(selectedIdentity.tags).map(([k, v]) => (
                        <span key={k} className="pill pill-cyan">
                          {k}={v}
                        </span>
                      ))}
                    </div>
                  </div>

                  {selectedIdentity.trust_policy && (
                    <div>
                      <div className="stat-label" style={{ marginBottom: 4 }}>Trust Policy (AssumeRole)</div>
                      <pre className="json-box">{JSON.stringify(selectedIdentity.trust_policy, null, 2)}</pre>
                    </div>
                  )}

                  {selectedIdentity.permission_boundary && (
                    <div>
                      <div className="stat-label" style={{ marginBottom: 4 }}>
                        Permission Boundary: {selectedIdentity.permission_boundary}
                      </div>
                      <pre className="json-box">
                        {JSON.stringify(
                          policyMap.get(selectedIdentity.permission_boundary)?.document ?? {},
                          null,
                          2
                        )}
                      </pre>
                    </div>
                  )}

                  {selectedIdentity.attached_policies.map((pname) => (
                    <div key={pname}>
                      <div className="stat-label" style={{ marginBottom: 4 }}>Attached Policy: {pname}</div>
                      <pre className="json-box">
                        {JSON.stringify(policyMap.get(pname)?.document ?? {}, null, 2)}
                      </pre>
                    </div>
                  ))}

                  {Object.entries(selectedIdentity.inline_policies).map(([iname, doc]) => (
                    <div key={iname}>
                      <div className="stat-label" style={{ marginBottom: 4 }}>Inline Policy: {iname}</div>
                      <pre className="json-box">{JSON.stringify(doc, null, 2)}</pre>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {subTab === "snapshots" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {snapshots.map((snap) => (
              <div key={snap.snapshot_id} className="stage-card">
                <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
                  <div>
                    <span className="pill pill-cyan mono">{snap.snapshot_id}</span>{" "}
                    <strong className="mono">{snap.resource_id}</strong>{" "}
                    <span style={{ color: "var(--text-muted)" }}>({snap.resource_type})</span>
                  </div>
                  <div className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                    {snap.captured_at} · by {snap.changed_by}
                  </div>
                </div>
                <p style={{ margin: "8px 0 4px" }}>{snap.summary}</p>
                <div className="pill pill-amber" style={{ marginBottom: 8 }}>{snap.diff_note}</div>
                <pre className="json-box">{JSON.stringify(snap.config, null, 2)}</pre>
              </div>
            ))}
          </div>
        )}

        {subTab === "simulator" && (
          <div className="split-2">
            <form onSubmit={runSimulation} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <label>
                <div className="stat-label" style={{ marginBottom: 4 }}>Caller Principal</div>
                <select
                  className="select"
                  style={{ width: "100%" }}
                  value={simPrincipal}
                  onChange={(e) => setSimPrincipal(e.target.value)}
                >
                  {identities.map((i) => (
                    <option key={i.principal_name} value={i.principal_name}>
                      {i.principal_name} ({i.principal_type})
                    </option>
                  ))}
                </select>
              </label>

              <label>
                <div className="stat-label" style={{ marginBottom: 4 }}>IAM Action</div>
                <input
                  className="input mono"
                  style={{ width: "100%" }}
                  value={simAction}
                  onChange={(e) => setSimAction(e.target.value)}
                />
              </label>

              <label>
                <div className="stat-label" style={{ marginBottom: 4 }}>Target Resource ARN</div>
                <input
                  className="input mono"
                  style={{ width: "100%" }}
                  value={simResource}
                  onChange={(e) => setSimResource(e.target.value)}
                />
              </label>

              <label>
                <div className="stat-label" style={{ marginBottom: 4 }}>Request Context JSON</div>
                <textarea
                  className="textarea mono"
                  rows={6}
                  style={{ width: "100%" }}
                  value={simContextJson}
                  onChange={(e) => setSimContextJson(e.target.value)}
                />
              </label>

              <button type="submit" className="btn btn-primary">
                <Play size={14} /> Evaluate Effective Permissions
              </button>
              {simError && <div className="pill pill-red">{simError}</div>}
            </form>

            <div>
              {simResult ? (
                <div className="stage-card">
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 8 }}>
                    <strong>Simulation Decision</strong>
                    <span className={`pill ${simResult.allowed ? "pill-green" : "pill-red"}`}>
                      {simResult.allowed ? "ALLOWED" : "DENIED"}
                    </span>
                  </div>
                  <p style={{ marginTop: 0 }}>{simResult.decision_reason}</p>
                  <div className="stat-label" style={{ marginBottom: 4 }}>Evaluation Trace</div>
                  <pre className="json-box">{JSON.stringify(simResult.trace, null, 2)}</pre>
                </div>
              ) : (
                <div className="stat-card" style={{ color: "var(--text-secondary)" }}>
                  Test IAM identity policies, permission boundaries, and target role trust conditions (e.g.{" "}
                  <code className="mono">sts:AssumeRole</code>, <code className="mono">iam:PassRole</code>,{" "}
                  <code className="mono">secretsmanager:GetSecretValue</code>).
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
