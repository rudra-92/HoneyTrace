import { useEffect, useMemo, useState } from "react";
import { getFingerprintMatches, listFingerprints } from "../../api/fingerprints";
import type {
  BehavioralFingerprintResponse,
  FingerprintMatchResponse,
} from "../../types/fingerprint";
import { EmptyState, ErrorState, LoadingState } from "../StateFeedback";

interface GraphEdge {
  id: string;
  source: string;
  target: string;
  score: number;
  confidence: string;
}

interface PositionedNode {
  fp: BehavioralFingerprintResponse;
  x: number;
  y: number;
}

export function ThreatMemoryGraph() {
  const [fingerprints, setFingerprints] = useState<BehavioralFingerprintResponse[]>([]);
  const [edges, setEdges] = useState<GraphEdge[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const fps = await listFingerprints(
          { include_expired: false, limit: 30 },
          controller.signal
        );
        setFingerprints(fps);
        if (fps[0]) {
          setSelectedId((cur) => cur ?? fps[0]!.fingerprint_id);
        }

        // Load real similarity links from backend (bounded to first 15 fingerprints).
        const matchResults = await Promise.all(
          fps.slice(0, 15).map((fp) =>
            getFingerprintMatches(fp.fingerprint_id, { limit: 20 }, controller.signal)
              .then((matches) => ({ fpId: fp.fingerprint_id, matches }))
              .catch(() => ({ fpId: fp.fingerprint_id, matches: [] as FingerprintMatchResponse[] }))
          )
        );
        const seen = new Set<string>();
        const fpIdSet = new Set(fps.map((f) => f.fingerprint_id));
        const builtEdges: GraphEdge[] = [];
        for (const { fpId, matches } of matchResults) {
          for (const m of matches) {
            const other = m.compared_fingerprint_id;
            if (!fpIdSet.has(other) || other === fpId) continue;
            const pairKey = [fpId, other].sort().join("::");
            if (seen.has(pairKey)) continue;
            seen.add(pairKey);
            builtEdges.push({
              id: m.link_id,
              source: fpId,
              target: other,
              score: m.similarity_score,
              confidence: m.confidence,
            });
          }
        }
        setEdges(builtEdges);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setError(err instanceof Error ? err.message : "Failed to load Threat Memory graph.");
      } finally {
        setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, []);

  const layout = useMemo<{ nodes: PositionedNode[]; byId: Map<string, PositionedNode> }>(() => {
    // Show linked nodes first, plus up to 12 most recent fingerprints for readability.
    const linkedIds = new Set<string>();
    for (const e of edges) {
      linkedIds.add(e.source);
      linkedIds.add(e.target);
    }
    const visible = [
      ...fingerprints.filter((f) => linkedIds.has(f.fingerprint_id)),
      ...fingerprints.filter((f) => !linkedIds.has(f.fingerprint_id)).slice(0, Math.max(0, 12 - linkedIds.size)),
    ].slice(0, 16);

    const cx = 320;
    const cy = 150;
    const rx = Math.max(110, Math.min(250, visible.length * 22));
    const ry = Math.max(70, Math.min(115, visible.length * 10));

    const nodes: PositionedNode[] = visible.map((fp, idx) => {
      const angle = (2 * Math.PI * idx) / Math.max(1, visible.length) - Math.PI / 2;
      return {
        fp,
        x: Math.round(cx + rx * Math.cos(angle)),
        y: Math.round(cy + ry * Math.sin(angle)),
      };
    });
    const byId = new Map<string, PositionedNode>();
    for (const n of nodes) {
      byId.set(n.fp.fingerprint_id, n);
    }
    return { nodes, byId };
  }, [fingerprints, edges]);

  const selectedNode = selectedId ? layout.byId.get(selectedId) ?? null : null;

  if (loading) {
    return <LoadingState message="Building monochrome relationship graph..." />;
  }
  if (error) {
    return <ErrorState message={error} />;
  }
  if (fingerprints.length === 0) {
    return (
      <EmptyState
        title="No behavioral fingerprints recorded"
        description="Once honeypot events generate behavioral fingerprints, their cross-IP relationships will appear here."
      />
    );
  }

  return (
    <section className="card tm-graph-card">
      <div className="card-header">
        <div>
          <h3>Cross-IP Behavioral Relationship Graph</h3>
          <p className="muted-text">
            Displays real stored <span className="mono">fingerprint_links</span> only. Behavioral
            similarity never implies confirmed attacker identity.
          </p>
        </div>
        <span className="badge status-pill">
          {layout.nodes.length} nodes · {edges.length} link(s)
        </span>
      </div>

      <div className="tm-graph-grid">
        <div className="tm-graph-canvas">
          <svg
            viewBox="0 0 640 300"
            className="tm-svg"
            role="img"
            aria-label="Monochrome behavioral fingerprint relationship graph"
          >
            {edges.map((edge) => {
              const a = layout.byId.get(edge.source);
              const b = layout.byId.get(edge.target);
              if (!a || !b) return null;
              const midX = (a.x + b.x) / 2;
              const midY = (a.y + b.y) / 2;
              return (
                <g key={edge.id}>
                  <line
                    x1={a.x}
                    y1={a.y}
                    x2={b.x}
                    y2={b.y}
                    stroke="#F5F5F5"
                    strokeWidth={edge.confidence === "high" ? 2.2 : 1.2}
                    strokeDasharray={edge.confidence === "high" ? undefined : "4 3"}
                    strokeOpacity={0.75}
                  />
                  <text
                    x={midX}
                    y={midY - 5}
                    textAnchor="middle"
                    fill="#A1A1AA"
                    fontSize="10"
                    fontFamily="IBM Plex Mono, monospace"
                  >
                    {Math.round(edge.score * 100)}%
                  </text>
                </g>
              );
            })}

            {layout.nodes.map((node) => {
              const isSelected = node.fp.fingerprint_id === selectedId;
              const isLinked = edges.some(
                (e) =>
                  e.source === node.fp.fingerprint_id || e.target === node.fp.fingerprint_id
              );
              return (
                <g
                  key={node.fp.fingerprint_id}
                  onClick={() => setSelectedId(node.fp.fingerprint_id)}
                  style={{ cursor: "pointer" }}
                >
                  <circle
                    cx={node.x}
                    cy={node.y}
                    r={isSelected ? 11 : isLinked ? 8 : 6}
                    fill={isSelected ? "#F5F5F5" : isLinked ? "#202020" : "#0D0D0D"}
                    stroke={isSelected || isLinked ? "#F5F5F5" : "#52525B"}
                    strokeWidth={isSelected ? 2 : 1.2}
                  />
                  <text
                    x={node.x}
                    y={node.y + 21}
                    textAnchor="middle"
                    fill={isSelected ? "#F5F5F5" : "#A1A1AA"}
                    fontSize="9.5"
                    fontFamily="IBM Plex Mono, monospace"
                  >
                    {node.fp.source_ip ?? node.fp.fingerprint_id.slice(0, 8)}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        <aside className="tm-graph-inspector">
          <h4>Selected Node</h4>
          {selectedNode ? (
            <dl className="tm-inspector-dl">
              <dt>Fingerprint ID</dt>
              <dd className="mono">{selectedNode.fp.fingerprint_id}</dd>
              <dt>Source IP</dt>
              <dd className="mono">{selectedNode.fp.source_ip ?? "—"}</dd>
              <dt>Protocols</dt>
              <dd className="mono">
                {selectedNode.fp.protocols.length > 0
                  ? selectedNode.fp.protocols.join(", ")
                  : "—"}
              </dd>
              <dt>Events</dt>
              <dd className="mono">{selectedNode.fp.event_count}</dd>
              <dt>Simulation ID</dt>
              <dd className="mono">{selectedNode.fp.simulation_id ?? "—"}</dd>
              <dt>Last Seen</dt>
              <dd className="mono">{new Date(selectedNode.fp.last_seen).toLocaleString()}</dd>
            </dl>
          ) : (
            <p className="muted-text">Click a node in the graph to inspect its metadata.</p>
          )}
        </aside>
      </div>
    </section>
  );
}
