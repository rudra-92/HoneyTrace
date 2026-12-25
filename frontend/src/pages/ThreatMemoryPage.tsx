import { useState } from "react";
import { ThreatMemoryGraph } from "../components/attack-journey/ThreatMemoryGraph";
import { ThreatMemoryPanel } from "../components/attack-journey/ThreatMemoryPanel";

export function ThreatMemoryPage() {
  const [view, setView] = useState<"graph" | "list">("graph");

  return (
    <div className="page-stack">
      <div className="investigation-tabs" role="tablist" aria-label="Threat Memory views">
        <button
          type="button"
          role="tab"
          aria-selected={view === "graph"}
          className={`investigation-tab${view === "graph" ? " active" : ""}`}
          onClick={() => setView("graph")}
        >
          Relationship Graph
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={view === "list"}
          className={`investigation-tab${view === "list" ? " active" : ""}`}
          onClick={() => setView("list")}
        >
          Fingerprints &amp; Feedback
        </button>
      </div>

      {view === "graph" ? (
        <ThreatMemoryGraph />
      ) : (
        <ThreatMemoryPanel isIncidentScoped={false} limit={25} />
      )}
    </div>
  );
}
