import { useEffect, useState } from "react";
import { Archive, Database, Download, HardDrive, Search } from "lucide-react";
import { forensicsApi } from "../api/client";
import type { CloudResource, ForensicArtifact, StorageLog } from "../types/forensics";

interface PageSlice {
  items: StorageLog[];
  nextCursor: string | null;
}

export function StorageAndResources() {
  const [resources, setResources] = useState<CloudResource[]>([]);
  const [artifacts, setArtifacts] = useState<ForensicArtifact[]>([]);
  const [downloading, setDownloading] = useState<string | null>(null);
  const [artifactError, setArtifactError] = useState<string | null>(null);

  const [pages, setPages] = useState<PageSlice[]>([]);
  const [pageIdx, setPageIdx] = useState(0);
  const [total, setTotal] = useState(0);
  const [loadingLogs, setLoadingLogs] = useState(false);
  const [logError, setLogError] = useState<string | null>(null);

  const [bucket, setBucket] = useState("");
  const [remoteIp, setRemoteIp] = useState("");
  const [q, setQ] = useState("");
  const [selectedLog, setSelectedLog] = useState<StorageLog | null>(null);

  const fetchSlice = async (cursor?: string | null, resetStack = false) => {
    setLoadingLogs(true);
    setLogError(null);
    try {
      const res = await forensicsApi.getStorageLogs({
        bucket_name: bucket,
        remote_ip: remoteIp,
        q,
        cursor: cursor ?? undefined,
        page_size: 20,
      });
      setTotal(res.total);
      const slice: PageSlice = { items: res.items, nextCursor: res.next_cursor };
      if (resetStack) {
        setPages([slice]);
        setPageIdx(0);
      } else {
        setPages((prev) => {
          const updated = [...prev, slice];
          setPageIdx(updated.length - 1);
          return updated;
        });
      }
    } catch (err) {
      setLogError(err instanceof Error ? err.message : "Failed to query storage logs.");
    } finally {
      setLoadingLogs(false);
    }
  };

  useEffect(() => {
    void forensicsApi.getResources().then((r) => setResources(r.items));
    void forensicsApi.getArtifacts().then((a) => setArtifacts(a.items));
    void fetchSlice(null, true);
  }, []);

  const handleDownload = async (name: string) => {
    setDownloading(name);
    setArtifactError(null);
    try {
      await forensicsApi.downloadArtifact(name);
    } catch (err) {
      setArtifactError(err instanceof Error ? err.message : "Artifact download failed.");
    } finally {
      setDownloading(null);
    }
  };

  const currentSlice = pages[pageIdx] ?? { items: [], nextCursor: null };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <Archive size={15} />
            Captured Forensic Artifacts (Binary Bundles &amp; Cold Archives)
          </div>
          <span className="pill pill-cyan">{artifacts.length} artifacts</span>
        </div>
        <div className="panel-body">
          {artifactError && <div className="pill pill-red" style={{ marginBottom: 10 }}>{artifactError}</div>}
          <div className="split-2">
            {artifacts.map((art) => (
              <div key={art.name} className="stat-card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                  <strong className="mono" style={{ color: "var(--accent-cyan)" }}>{art.name}</strong>
                  <span className="pill mono">{art.size_bytes.toLocaleString()} B</span>
                </div>
                <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>{art.description}</div>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={downloading === art.name}
                  onClick={() => void handleDownload(art.name)}
                >
                  <Download size={13} />
                  {downloading === art.name ? "Downloading..." : `Download ${art.name}`}
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <Database size={15} />
            Cloud Resource Inventory (Buckets, KMS, Secrets, Workloads)
          </div>
          <span className="pill">{resources.length} resources</span>
        </div>
        <div className="panel-body">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Resource ID</th>
                  <th>Type</th>
                  <th>Classification</th>
                  <th>Owner</th>
                  <th>Metadata</th>
                </tr>
              </thead>
              <tbody>
                {resources.map((r) => (
                  <tr key={r.resource_id}>
                    <td className="mono" style={{ fontWeight: 600 }}>{r.resource_id}</td>
                    <td>{r.resource_type}</td>
                    <td>
                      <span
                        className={`pill ${
                          r.classification.includes("crown-jewel")
                            ? "pill-red"
                            : r.classification.includes("decoy")
                            ? "pill-amber"
                            : ""
                        }`}
                      >
                        {r.classification}
                      </span>
                    </td>
                    <td>{r.owner_team}</td>
                    <td>
                      <pre className="json-box" style={{ padding: 6 }}>
                        {JSON.stringify(r.metadata)}
                      </pre>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <HardDrive size={15} />
            Object Storage Data-Plane Access Logs
          </div>
          <span className="pill">{total.toLocaleString()} records</span>
        </div>
        <div className="panel-body">
          <form
            className="filter-bar"
            onSubmit={(e) => {
              e.preventDefault();
              void fetchSlice(null, true);
            }}
          >
            <input
              className="input"
              style={{ flex: "1 1 200px" }}
              placeholder="Search object key, request ID, metadata..."
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
            <input
              className="input"
              placeholder="Bucket name"
              value={bucket}
              onChange={(e) => setBucket(e.target.value)}
            />
            <input
              className="input mono"
              placeholder="Remote IP"
              value={remoteIp}
              onChange={(e) => setRemoteIp(e.target.value)}
            />
            <button type="submit" className="btn btn-primary" disabled={loadingLogs}>
              <Search size={14} /> Filter Storage Logs
            </button>
          </form>

          {logError && <div className="pill pill-red" style={{ marginBottom: 10 }}>{logError}</div>}

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Timestamp (UTC)</th>
                  <th>Bucket</th>
                  <th>Operation</th>
                  <th>Object Key</th>
                  <th>Principal</th>
                  <th>Remote IP</th>
                  <th>Bytes</th>
                </tr>
              </thead>
              <tbody>
                {currentSlice.items.map((l) => (
                  <tr
                    key={l.log_id}
                    className="clickable"
                    onClick={() => setSelectedLog(l)}
                  >
                    <td className="mono">{l.event_time}</td>
                    <td className="mono">{l.bucket_name}</td>
                    <td className="mono">{l.operation}</td>
                    <td className="mono">{l.object_key}</td>
                    <td>{l.principal_name}</td>
                    <td className="mono">{l.remote_ip}</td>
                    <td className="mono">{l.bytes_transferred.toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="pagination">
            <span>
              Cursor Page {pageIdx + 1} (showing {currentSlice.items.length} of {total.toLocaleString()} matching)
            </span>
            <div style={{ display: "flex", gap: 8 }}>
              <button
                className="btn"
                disabled={pageIdx <= 0 || loadingLogs}
                onClick={() => setPageIdx((idx) => Math.max(0, idx - 1))}
              >
                Previous
              </button>
              <button
                className="btn"
                disabled={loadingLogs || (pageIdx === pages.length - 1 && !currentSlice.nextCursor)}
                onClick={() => {
                  if (pageIdx < pages.length - 1) {
                    setPageIdx((idx) => idx + 1);
                  } else if (currentSlice.nextCursor) {
                    void fetchSlice(currentSlice.nextCursor, false);
                  }
                }}
              >
                Next
              </button>
            </div>
          </div>

          {selectedLog && (
            <div style={{ marginTop: 14 }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6 }}>
                <strong className="mono" style={{ color: "var(--accent-cyan)" }}>
                  Storage Request: {selectedLog.request_id}
                </strong>
                <button className="btn" onClick={() => setSelectedLog(null)}>Close</button>
              </div>
              <pre className="json-box">{JSON.stringify(selectedLog, null, 2)}</pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
