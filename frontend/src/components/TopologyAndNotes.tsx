import { useEffect, useMemo, useState } from "react";
import { Network, NotebookPen } from "lucide-react";
import { forensicsApi } from "../api/client";
import type { TopologyData } from "../types/forensics";

interface Props {
  sessionTag: string;
}

export function TopologyAndNotes({ sessionTag }: Props) {
  const [topology, setTopology] = useState<TopologyData>({ nodes: [], edges: [] });
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const storageKey = `aether_forensics_notes_${sessionTag}`;
  const [notes, setNotes] = useState<string>(() => localStorage.getItem(storageKey) ?? "");

  useEffect(() => {
    setNotes(localStorage.getItem(storageKey) ?? "");
  }, [storageKey]);

  useEffect(() => {
    void forensicsApi.getTopology().then(setTopology);
  }, []);

  const handleNotesChange = (val: string) => {
    setNotes(val);
    localStorage.setItem(storageKey, val);
  };

  // Layout nodes into deterministic columns by kind so graph is legible without overlaps
  const layout = useMemo(() => {
    const columns: Record<string, number> = {
      ComputeWorkload: 0,
      AWSService: 0,
      Account: 0,
      IAMRole: 1,
      IAMUser: 1,
      ServiceAccount: 1,
      KMSKey: 2,
      SecretsManagerSecret: 2,
      S3Bucket: 2,
    };
    const buckets: Record<number, typeof topology.nodes> = { 0: [], 1: [], 2: [] };
    for (const node of topology.nodes) {
      const col = columns[node.kind] ?? 1;
      buckets[col].push(node);
    }
    const pos = new Map<string, { x: number; y: number }>();
    const colX = [120, 420, 740];
    [0, 1, 2].forEach((c) => {
      buckets[c].forEach((n, idx) => {
        pos.set(n.id, { x: colX[c], y: 52 + idx * 54 });
      });
    });
    const maxRows = Math.max(buckets[0].length, buckets[1].length, buckets[2].length, 1);
    return { pos, height: Math.max(360, maxRows * 54 + 60) };
  }, [topology.nodes]);

  const selectedNode = topology.nodes.find((n) => n.id === selectedNodeId) ?? null;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <Network size={15} />
            IAM Trust, PassRole & Resource Relationship Map
          </div>
          <span className="pill">
            {topology.nodes.length} nodes · {topology.edges.length} edges
          </span>
        </div>
        <div className="panel-body">
          <div style={{ overflowX: "auto", border: "1px solid var(--border-subtle)", borderRadius: 6, background: "#05080f" }}>
            <svg width={920} height={layout.height} style={{ display: "block" }}>
              <defs>
                <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#475569" />
                </marker>
              </defs>
              {topology.edges.map((edge, idx) => {
                const src = layout.pos.get(edge.source);
                const dst = layout.pos.get(edge.target);
                if (!src || !dst) return null;
                const isPassRole = edge.relation === "iam:PassRole";
                const stroke = isPassRole ? "#f59e0b" : "#334155";
                const midX = (src.x + dst.x) / 2;
                const midY = (src.y + dst.y) / 2;
                return (
                  <g key={`${edge.source}-${edge.target}-${idx}`}>
                    <line
                      x1={src.x + 85}
                      y1={src.y}
                      x2={dst.x - 95}
                      y2={dst.y}
                      stroke={stroke}
                      strokeWidth={isPassRole ? 1.8 : 1.1}
                      strokeDasharray={isPassRole ? "5,3" : undefined}
                      markerEnd="url(#arrow)"
                    />
                    <text
                      x={midX}
                      y={midY - 4}
                      fill={isPassRole ? "#f59e0b" : "#64748b"}
                      fontSize={10}
                      textAnchor="middle"
                    >
                      {edge.relation}
                    </text>
                  </g>
                );
              })}

              {topology.nodes.map((node) => {
                const p = layout.pos.get(node.id);
                if (!p) return null;
                const isSelected = selectedNodeId === node.id;
                const border = isSelected
                  ? "#22d3ee"
                  : node.boundary === null && node.kind === "IAMRole"
                  ? "#f59e0b"
                  : "#334155";
                return (
                  <g
                    key={node.id}
                    transform={`translate(${p.x - 90}, ${p.y - 18})`}
                    style={{ cursor: "pointer" }}
                    onClick={() => setSelectedNodeId(node.id)}
                  >
                    <rect
                      width={180}
                      height={36}
                      rx={5}
                      fill="#0d1420"
                      stroke={border}
                      strokeWidth={isSelected ? 2 : 1.2}
                    />
                    <text x={90} y={15} fill="#e2e8f0" fontSize={11} fontWeight={600} textAnchor="middle">
                      {node.label.length > 24 ? `${node.label.slice(0, 22)}..` : node.label}
                    </text>
                    <text x={90} y={28} fill="#64748b" fontSize={9.5} textAnchor="middle">
                      {node.kind}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          {selectedNode && (
            <div style={{ marginTop: 12 }}>
              <pre className="json-box">{JSON.stringify(selectedNode, null, 2)}</pre>
            </div>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <NotebookPen size={15} />
            Case Notes Scratchpad (Local Browser Session {sessionTag})
          </div>
          <button className="btn" onClick={() => handleNotesChange("")}>
            Clear Notes
          </button>
        </div>
        <div className="panel-body">
          <textarea
            className="textarea mono"
            rows={10}
            style={{ width: "100%" }}
            placeholder="Record correlated timestamps, AccessKeyIds, snapshot diffs, and attack path hypotheses..."
            value={notes}
            onChange={(e) => handleNotesChange(e.target.value)}
          />
        </div>
      </div>
    </div>
  );
}
