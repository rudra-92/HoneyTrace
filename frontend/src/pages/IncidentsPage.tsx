import { FormEvent, useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ChevronLeft, ChevronRight, RefreshCw, Search } from "lucide-react";
import { listIncidents, updateIncidentStatus } from "../api/incidents";
import { EmptyState, ErrorState, LoadingState } from "../components/StateFeedback";
import type {
  IncidentResponse,
  IncidentSeverity,
  IncidentStatus,
} from "../types/incident";

const PAGE_SIZE = 20;

const NEXT_INCIDENT_STATUS: Record<IncidentStatus, IncidentStatus[]> = {
  open: ["investigating", "resolved"],
  investigating: ["open", "resolved"],
  resolved: [],
};

export function IncidentsPage() {
  const [incidents, setIncidents] = useState<IncidentResponse[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(0);

  const [severity, setSeverity] = useState<IncidentSeverity | "">("");
  const [statusFilter, setStatusFilter] = useState<IncidentStatus | "">("");
  const [sourceIp, setSourceIp] = useState("");
  const [simulationId, setSimulationId] = useState("");

  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);

  const loadIncidents = useCallback(
    async (pageIndex: number, signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const items = await listIncidents(
          {
            severity: severity || undefined,
            status: statusFilter || undefined,
            source_ip: sourceIp.trim() || undefined,
            simulation_id: simulationId.trim() || undefined,
            skip: pageIndex * PAGE_SIZE,
            limit: PAGE_SIZE,
          },
          signal
        );
        setIncidents(items);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setError(err instanceof Error ? err.message : "Failed to load incidents.");
      } finally {
        setLoading(false);
      }
    },
    [severity, statusFilter, sourceIp, simulationId]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadIncidents(page, controller.signal);
    return () => controller.abort();
  }, [page, loadIncidents]);

  const handleStatusChange = async (incidentId: string, nextStatus: IncidentStatus) => {
    setUpdatingId(incidentId);
    setStatusError(null);
    try {
      await updateIncidentStatus(incidentId, nextStatus);
      await loadIncidents(page);
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : "Failed to update incident status.");
    } finally {
      setUpdatingId(null);
    }
  };

  const handleApply = (e: FormEvent) => {
    e.preventDefault();
    setPage(0);
    void loadIncidents(0);
  };

  const handleReset = () => {
    setSeverity("");
    setStatusFilter("");
    setSourceIp("");
    setSimulationId("");
    setPage(0);
  };

  return (
    <div className="page-stack">
      <section className="card">
        <div className="card-header">
          <div>
            <h2>Correlated Incidents</h2>
            <p className="muted-text">
              Cross-honeypot incidents correlated within HoneyTrace&apos;s configurable window.
            </p>
          </div>
          <button
            type="button"
            className="btn-secondary sensor-refresh-btn"
            onClick={() => void loadIncidents(page)}
            disabled={loading}
          >
            <RefreshCw size={14} aria-hidden="true" /> Refresh
          </button>
        </div>

        <form className="filter-bar" onSubmit={handleApply}>
          <select
            className="filter-select"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as IncidentSeverity | "")}
            aria-label="Filter incidents by severity"
          >
            <option value="">All Severities</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
          <select
            className="filter-select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as IncidentStatus | "")}
            aria-label="Filter incidents by status"
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
          </select>
          <input
            type="text"
            className="filter-input"
            placeholder="Source IP"
            value={sourceIp}
            onChange={(e) => setSourceIp(e.target.value)}
            aria-label="Filter incidents by source IP"
          />
          <input
            type="text"
            className="filter-input"
            placeholder="Simulation ID"
            value={simulationId}
            onChange={(e) => setSimulationId(e.target.value)}
            aria-label="Filter incidents by simulation ID"
          />
          <div className="filter-actions">
            <button type="submit" className="btn-secondary sensor-refresh-btn">
              <Search size={14} aria-hidden="true" /> Apply
            </button>
            <button type="button" className="mitre-expand-btn" onClick={handleReset}>
              Clear
            </button>
          </div>
        </form>
        {statusError && (
          <p className="tm-feedback-error" role="alert">
            {statusError}
          </p>
        )}
      </section>

      {loading ? (
        <LoadingState message="Loading incidents from /api/v1/incidents..." />
      ) : error ? (
        <ErrorState message={error} onRetry={() => void loadIncidents(page)} />
      ) : !incidents || incidents.length === 0 ? (
        <EmptyState
          title="No incidents found"
          description="No correlated incidents matched the current filters."
        />
      ) : (
        <div className="card table-card">
          <div className="card-header">
            <h3>Showing {incidents.length} incident(s)</h3>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Source IP</th>
                  <th>Honeypots</th>
                  <th>Last Seen</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((inc) => {
                  const nextOpts = NEXT_INCIDENT_STATUS[inc.status];
                  return (
                    <tr key={inc.incident_id}>
                      <td>{inc.title}</td>
                      <td>
                        <span className={`badge severity-${inc.severity}`}>{inc.severity}</span>
                      </td>
                      <td>
                        <div className="status-inline">
                          <span className="badge status-pill">{inc.status}</span>
                          {nextOpts.length > 0 && (
                            <select
                              className="tm-feedback-select"
                              aria-label={`Update status for incident ${inc.incident_id}`}
                              value=""
                              disabled={updatingId === inc.incident_id}
                              onChange={(e) => {
                                if (e.target.value) {
                                  void handleStatusChange(
                                    inc.incident_id,
                                    e.target.value as IncidentStatus
                                  );
                                }
                              }}
                            >
                              <option value="">Set...</option>
                              {nextOpts.map((st) => (
                                <option key={st} value={st}>
                                  {st}
                                </option>
                              ))}
                            </select>
                          )}
                        </div>
                      </td>
                      <td className="mono">{inc.source_ip}</td>
                      <td>{inc.honeypot_ids.join(", ")}</td>
                      <td className="mono">{new Date(inc.last_seen).toLocaleString()}</td>
                      <td>
                        <Link className="card-link" to={`/incidents/${inc.incident_id}`}>
                          Investigate →
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div className="pagination-bar">
            <button
              type="button"
              className="btn-secondary sensor-refresh-btn"
              disabled={page === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
            >
              <ChevronLeft size={14} aria-hidden="true" /> Previous
            </button>
            <span className="muted-text mono">
              Page {page + 1} · {incidents.length} shown
            </span>
            <button
              type="button"
              className="btn-secondary sensor-refresh-btn"
              disabled={incidents.length < PAGE_SIZE}
              onClick={() => setPage((p) => p + 1)}
            >
              Next <ChevronRight size={14} aria-hidden="true" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
