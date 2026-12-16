import { useEffect, useState } from "react";
import { Activity, FileSearch, HardDrive, Network, Shield, ShieldAlert } from "lucide-react";
import { forensicsApi } from "./api/client";
import { AuditExplorer } from "./components/AuditExplorer";
import { IamAnalyzer } from "./components/IamAnalyzer";
import { StageSidebar } from "./components/StageSidebar";
import { StorageAndResources } from "./components/StorageAndResources";
import { TopologyAndNotes } from "./components/TopologyAndNotes";
import type { EvidenceSummary, InvestigationStatus } from "./types/forensics";

type TabId = "brief" | "audit" | "iam" | "storage" | "topology";

export default function App() {
  const [tab, setTab] = useState<TabId>("brief");
  const [status, setStatus] = useState<InvestigationStatus | null>(null);
  const [summary, setSummary] = useState<EvidenceSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      try {
        const sess = await forensicsApi.bootstrapSession();
        setStatus(sess);
        const sum = await forensicsApi.getSummary();
        setSummary(sum);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to initialize forensic workbench.");
      }
    })();
  }, []);

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand-group">
          <div className="brand-badge">
            <Shield size={18} />
          </div>
          <div>
            <div className="brand-title">AETHER SYSTEMS // GHOST IN THE CLOUD</div>
            <div className="brand-sub">
              Enterprise Cloud Security Operations & Forensic Investigation Workbench
            </div>
          </div>
        </div>
        <div className="topbar-meta">
          <span className="pill pill-red">Live Competition · Human-Only</span>
          {summary && (
            <>
              <span className="pill mono">Account {summary.account_id}</span>
              <span className="pill mono">{summary.primary_region}</span>
            </>
          )}
          {status && (
            <span className={`pill ${status.completed ? "pill-green" : "pill-amber"}`}>
              Stage {status.current_stage} of 6
            </span>
          )}
        </div>
      </header>

      <nav className="nav-tabs">
        <button className={`nav-tab ${tab === "brief" ? "active" : ""}`} onClick={() => setTab("brief")}>
          <Activity size={14} /> Incident Brief
        </button>
        <button className={`nav-tab ${tab === "audit" ? "active" : ""}`} onClick={() => setTab("audit")}>
          <FileSearch size={14} /> CloudTrail Audit Logs
        </button>
        <button className={`nav-tab ${tab === "iam" ? "active" : ""}`} onClick={() => setTab("iam")}>
          <ShieldAlert size={14} /> IAM, Trust & Snapshots
        </button>
        <button className={`nav-tab ${tab === "storage" ? "active" : ""}`} onClick={() => setTab("storage")}>
          <HardDrive size={14} /> Resources, Storage & Artifacts
        </button>
        <button className={`nav-tab ${tab === "topology" ? "active" : ""}`} onClick={() => setTab("topology")}>
          <Network size={14} /> Topology & Case Notes
        </button>
      </nav>

      {error && (
        <div style={{ padding: "16px 24px" }}>
          <div className="pill pill-red">{error}</div>
        </div>
      )}

      <main className="workspace">
        <div>
          {tab === "brief" && (
            <div className="panel">
              <div className="panel-header">
                <div className="panel-title">
                  <Activity size={15} />
                  Incident Dossier: IR-2026-1118-AETHER
                </div>
                <span className="pill pill-red">Severity: Critical</span>
              </div>
              <div className="panel-body">
                {status && (
                  <div
                    className="stage-card"
                    style={{
                      borderColor: "rgba(244, 63, 94, 0.45)",
                      background: "rgba(244, 63, 94, 0.08)",
                      marginBottom: 14,
                    }}
                  >
                    <strong style={{ color: "var(--accent-red)", fontSize: 12 }}>
                      AUTHORIZED COMPETITION SCOPE NOTICE
                    </strong>
                    <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4 }}>
                      {status.competition_scope}
                    </div>
                  </div>
                )}

                {summary && (
                  <div className="grid-stats">
                    <div className="stat-card">
                      <div className="stat-label">CloudTrail Events</div>
                      <div className="stat-value">{summary.counts.audit_events.toLocaleString()}</div>
                    </div>
                    <div className="stat-card">
                      <div className="stat-label">Storage Access Logs</div>
                      <div className="stat-value">{summary.counts.storage_logs.toLocaleString()}</div>
                    </div>
                    <div className="stat-card">
                      <div className="stat-label">IAM Identities</div>
                      <div className="stat-value">{summary.counts.iam_identities}</div>
                    </div>
                    <div className="stat-card">
                      <div className="stat-label">Cloud Resources</div>
                      <div className="stat-value">{summary.counts.cloud_resources}</div>
                    </div>
                    <div className="stat-card">
                      <div className="stat-label">Config Snapshots</div>
                      <div className="stat-value">{summary.counts.config_snapshots}</div>
                    </div>
                  </div>
                )}

                <h3 style={{ marginTop: 4 }}>Scenario Briefing</h3>
                <p style={{ color: "var(--text-secondary)" }}>
                  AETHER SYSTEMS detected anomalous administrative activity and potential exfiltration of cryptographic
                  custody archives across its primary cloud account (<code className="mono">492018473920</code>) during
                  the early hours of <strong>2026-11-18 UTC</strong>. You have been retained as an external cloud
                  forensic investigator with access to SIEM-filtered CloudTrail events, S3 data-plane logs, IAM policy
                  documents, historical configuration snapshots, captured forensic artifact bundles, and an interactive
                  IAM Policy Simulator.
                </p>

                <h4>Investigation Guidance</h4>
                <ul style={{ color: "var(--text-secondary)", paddingLeft: 18 }}>
                  <li>Expect high-volume background operational traffic and false-positive noise (failed legacy logins, scheduled ETL runs, deprecated buckets).</li>
                  <li>Use targeted SIEM filters (<code className="mono">source_ip</code>, <code className="mono">event_name</code>, <code className="mono">principal_name</code>, <code className="mono">access_key_id</code>, time windows) rather than broad log paging.</li>
                  <li>Download and inspect captured forensic artifacts in the <strong>Resources, Storage &amp; Artifacts</strong> tab for cold-rotated telemetry and Lambda bundle configs.</li>
                  <li>Use the <strong>IAM Simulator</strong> to test whether role trust policies, tags, and permission boundaries allow or block lateral pivots.</li>
                </ul>

                {summary && (
                  <div className="stat-card" style={{ marginTop: 14 }}>
                    <div className="stat-label">Captured Telemetry Window (UTC)</div>
                    <div className="mono" style={{ marginTop: 4 }}>
                      {summary.window.earliest} &rarr; {summary.window.latest}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === "audit" && <AuditExplorer />}
          {tab === "iam" && <IamAnalyzer />}
          {tab === "storage" && <StorageAndResources />}
          {tab === "topology" && status && <TopologyAndNotes sessionTag={status.session_tag} />}
        </div>

        {status && <StageSidebar status={status} onStatusUpdate={setStatus} />}
      </main>
    </div>
  );
}
