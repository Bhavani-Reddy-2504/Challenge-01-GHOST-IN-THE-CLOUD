import { useEffect, useState } from "react";
import { Filter, Search } from "lucide-react";
import { forensicsApi } from "../api/client";
import type { AuditEvent } from "../types/forensics";

interface PageSlice {
  items: AuditEvent[];
  nextCursor: string | null;
}

export function AuditExplorer() {
  const [pages, setPages] = useState<PageSlice[]>([]);
  const [pageIdx, setPageIdx] = useState(0);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [queryError, setQueryError] = useState<string | null>(null);
  const [selected, setSelected] = useState<AuditEvent | null>(null);

  const [q, setQ] = useState("");
  const [principal, setPrincipal] = useState("");
  const [eventName, setEventName] = useState("");
  const [accessKeyId, setAccessKeyId] = useState("");
  const [sourceIp, setSourceIp] = useState("");
  const [startTime, setStartTime] = useState("");
  const [endTime, setEndTime] = useState("");
  const [errorOnly, setErrorOnly] = useState(false);

  const fetchSlice = async (cursor?: string | null, resetStack = false) => {
    setLoading(true);
    setQueryError(null);
    try {
      const res = await forensicsApi.getAuditEvents({
        q,
        principal_name: principal,
        event_name: eventName,
        access_key_id: accessKeyId,
        source_ip: sourceIp,
        start_time: startTime,
        end_time: endTime,
        error_only: errorOnly,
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
      setQueryError(err instanceof Error ? err.message : "Query failed.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchSlice(null, true);
  }, []);

  const currentSlice = pages[pageIdx] ?? { items: [], nextCursor: null };

  return (
    <div className="panel">
      <div className="panel-header">
        <div className="panel-title">
          <Filter size={15} />
          CloudTrail Control-Plane & STS SIEM Explorer
        </div>
        <span className="pill">{total.toLocaleString()} matching events</span>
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
            placeholder="Keyword (ARN, params, agent...)"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <input
            className="input"
            placeholder="Principal name"
            value={principal}
            onChange={(e) => setPrincipal(e.target.value)}
          />
          <input
            className="input"
            placeholder="EventName (e.g. AssumeRole)"
            value={eventName}
            onChange={(e) => setEventName(e.target.value)}
          />
          <input
            className="input mono"
            placeholder="AccessKeyId"
            value={accessKeyId}
            onChange={(e) => setAccessKeyId(e.target.value)}
          />
          <input
            className="input mono"
            placeholder="Source IP"
            value={sourceIp}
            onChange={(e) => setSourceIp(e.target.value)}
          />
          <input
            className="input mono"
            placeholder="Start ISO (2026-11-18T01:00:00Z)"
            value={startTime}
            onChange={(e) => setStartTime(e.target.value)}
          />
          <input
            className="input mono"
            placeholder="End ISO (2026-11-18T04:00:00Z)"
            value={endTime}
            onChange={(e) => setEndTime(e.target.value)}
          />
          <label className="pill" style={{ cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={errorOnly}
              onChange={(e) => setErrorOnly(e.target.checked)}
            />
            Errors only
          </label>
          <button type="submit" className="btn btn-primary" disabled={loading}>
            <Search size={14} /> Query Logs
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => {
              setQ("");
              setPrincipal("");
              setEventName("");
              setAccessKeyId("");
              setSourceIp("");
              setStartTime("");
              setEndTime("");
              setErrorOnly(false);
              setTimeout(() => void fetchSlice(null, true), 0);
            }}
          >
            Clear
          </button>
        </form>

        {queryError && (
          <div className="pill pill-red" style={{ marginBottom: 10 }}>
            {queryError}
          </div>
        )}

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Timestamp (UTC)</th>
                <th>Event</th>
                <th>Principal</th>
                <th>AccessKeyId</th>
                <th>Source IP</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {currentSlice.items.map((ev) => (
                <tr
                  key={ev.event_id}
                  className="clickable"
                  onClick={() => setSelected(ev)}
                  style={{
                    background:
                      selected?.event_id === ev.event_id ? "rgba(34, 211, 238, 0.08)" : undefined,
                  }}
                >
                  <td className="mono">{ev.event_time}</td>
                  <td>
                    <div className="mono" style={{ fontWeight: 600 }}>{ev.event_name}</div>
                    <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{ev.event_source}</div>
                  </td>
                  <td>{ev.principal_name}</td>
                  <td className="mono">{ev.access_key_id}</td>
                  <td className="mono">{ev.source_ip}</td>
                  <td>
                    {ev.error_code ? (
                      <span className="pill pill-red">{ev.error_code}</span>
                    ) : (
                      <span className="pill pill-green">Success</span>
                    )}
                  </td>
                </tr>
              ))}
              {currentSlice.items.length === 0 && (
                <tr>
                  <td colSpan={6} style={{ textAlign: "center", color: "var(--text-muted)", padding: 24 }}>
                    No audit events match current filters.
                  </td>
                </tr>
              )}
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
              disabled={pageIdx <= 0 || loading}
              onClick={() => setPageIdx((idx) => Math.max(0, idx - 1))}
            >
              Previous
            </button>
            <button
              className="btn"
              disabled={loading || (pageIdx === pages.length - 1 && !currentSlice.nextCursor)}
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

        {selected && (
          <div style={{ marginTop: 16 }}>
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6 }}>
              <strong className="mono" style={{ color: "var(--accent-cyan)" }}>
                Event Detail: {selected.event_id}
              </strong>
              <button className="btn" onClick={() => setSelected(null)}>
                Close
              </button>
            </div>
            <pre className="json-box">{JSON.stringify(selected, null, 2)}</pre>
          </div>
        )}
      </div>
    </div>
  );
}
