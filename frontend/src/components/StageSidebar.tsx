import { useState } from "react";
import { CheckCircle2, ChevronDown, ChevronUp, Flag, Lock, RotateCcw, ShieldCheck } from "lucide-react";
import { forensicsApi } from "../api/client";
import type { InvestigationStatus, VerifyResponse } from "../types/forensics";

interface Props {
  status: InvestigationStatus;
  onStatusUpdate: (next: InvestigationStatus) => void;
}

export function StageSidebar({ status, onStatusUpdate }: Props) {
  const [inputs, setInputs] = useState<Record<number, Record<string, string>>>({});
  const [feedback, setFeedback] = useState<Record<number, VerifyResponse>>({});
  const [expandedSolved, setExpandedSolved] = useState<Record<number, boolean>>({});
  const [busyStage, setBusyStage] = useState<number | null>(null);
  const [resetting, setResetting] = useState(false);

  const setField = (stage: number, field: string, value: string) => {
    setInputs((prev) => ({
      ...prev,
      [stage]: { ...(prev[stage] ?? {}), [field]: value },
    }));
  };

  const submitStage = async (e: React.FormEvent, stage: number) => {
    e.preventDefault();
    setBusyStage(stage);
    try {
      const res = await forensicsApi.verifyStage(stage, inputs[stage] ?? {});
      setFeedback((prev) => ({ ...prev, [stage]: res }));
      if (res.verified) {
        setExpandedSolved((prev) => ({ ...prev, [stage]: false }));
        const refreshed = await forensicsApi.getStatus();
        onStatusUpdate(refreshed);
      }
    } catch (err) {
      setFeedback((prev) => ({
        ...prev,
        [stage]: {
          verified: false,
          stage,
          message: err instanceof Error ? err.message : "Submission failed.",
        },
      }));
    } finally {
      setBusyStage(null);
    }
  };

  const handleReset = async () => {
    setResetting(true);
    try {
      const next = await forensicsApi.resetSession();
      setInputs({});
      setFeedback({});
      setExpandedSolved({});
      onStatusUpdate(next);
    } finally {
      setResetting(false);
    }
  };

  return (
    <aside className="panel stage-sidebar">
      <div className="panel-header">
        <div className="panel-title">
          <ShieldCheck size={15} />
          Forensic Investigation Progress
        </div>
        <span className="pill pill-cyan">
          {status.solved_stages.length} / 6 Solved
        </span>
      </div>

      <div className="panel-body stage-sidebar-body">
        {status.completed && status.flag && (
          <div className="flag-box">
            <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 700, color: "var(--accent-green)" }}>
              <Flag size={15} /> Case Verified — Flag Unlocked
            </div>
            <pre className="json-box" style={{ marginTop: 8, color: "var(--accent-green)" }}>
              {status.flag}
            </pre>
          </div>
        )}

        {status.stages.map((st) => {
          const isSolved = status.solved_stages.includes(st.stage);
          const isUnlocked = st.stage <= status.current_stage || isSolved;
          const isActive = st.stage === status.current_stage && !status.completed;
          const isFormVisible = isUnlocked && (!isSolved || Boolean(expandedSolved[st.stage]));
          const fb = feedback[st.stage];

          return (
            <div
              key={st.stage}
              className={`stage-card ${isSolved ? "solved" : isActive ? "active" : !isUnlocked ? "locked" : ""}`}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                <strong style={{ fontSize: 12.5 }}>
                  Stage {st.stage}: {st.title}
                </strong>
                {isSolved ? (
                  <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <CheckCircle2 size={15} color="#10b981" />
                    <button
                      type="button"
                      className="btn"
                      style={{ padding: "2px 6px", fontSize: 11 }}
                      onClick={() =>
                        setExpandedSolved((prev) => ({ ...prev, [st.stage]: !prev[st.stage] }))
                      }
                    >
                      {expandedSolved[st.stage] ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                    </button>
                  </div>
                ) : !isUnlocked ? (
                  <Lock size={14} color="#64748b" />
                ) : (
                  <span className="pill pill-cyan">Active</span>
                )}
              </div>

              {(!isSolved || expandedSolved[st.stage]) && (
                <p style={{ margin: "6px 0 10px", fontSize: 12, color: "var(--text-secondary)" }}>
                  {st.objective}
                </p>
              )}

              {isFormVisible && (
                <form
                  onSubmit={(e) => void submitStage(e, st.stage)}
                  style={{ display: "flex", flexDirection: "column", gap: 8 }}
                >
                  {st.fields.map((f) => {
                    const inputId = `stage-${st.stage}-${f.name}`;
                    return (
                      <label key={f.name} htmlFor={inputId}>
                        <div className="stat-label" style={{ marginBottom: 3 }}>{f.label}</div>
                        <input
                          id={inputId}
                          name={f.name}
                          className="input mono"
                          style={{ width: "100%" }}
                          required
                          value={inputs[st.stage]?.[f.name] ?? ""}
                          onChange={(e) => setField(st.stage, f.name, e.target.value)}
                        />
                      </label>
                    );
                  })}
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={busyStage === st.stage}
                  >
                    {busyStage === st.stage ? "Verifying..." : isSolved ? "Re-verify Stage" : `Verify Stage ${st.stage}`}
                  </button>
                </form>
              )}

              {fb && (!isSolved || expandedSolved[st.stage]) && (
                <div
                  className={`pill ${fb.verified ? "pill-green" : "pill-red"}`}
                  style={{ marginTop: 8, width: "100%", justifyContent: "flex-start" }}
                >
                  {fb.message}
                </div>
              )}
            </div>
          );
        })}

        <div style={{ marginTop: 12, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
            Session: {status.session_tag}
          </span>
          <button className="btn btn-danger" onClick={() => void handleReset()} disabled={resetting}>
            <RotateCcw size={13} /> Reset Session
          </button>
        </div>
      </div>
    </aside>
  );
}
