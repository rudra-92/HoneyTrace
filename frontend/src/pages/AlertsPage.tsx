import { FormEvent, useCallback, useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, RefreshCw, Search, X } from "lucide-react";
import { getAlertDetails, listAlerts, updateAlertStatus } from "../api/alerts";
import { EmptyState, ErrorState, LoadingState } from "../components/StateFeedback";
import type {
  AlertDetailResponse,
  AlertResponse,
  AlertSeverity,
  AlertStatus,
} from "../types/alert";

const PAGE_SIZE = 20;

const NEXT_STATUS_OPTIONS: Record<AlertStatus, AlertStatus[]> = {
  open: ["investigating", "resolved"],
  investigating: ["open", "resolved"],
  resolved: [],
};

export function AlertsPage() {
  const [alerts, setAlerts] = useState<AlertResponse[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(0);

  const [severity, setSeverity] = useState<AlertSeverity | "">("");
  const [statusFilter, setStatusFilter] = useState<AlertStatus | "">("");
  const [ruleId, setRuleId] = useState("");
  const [honeypotId, setHoneypotId] = useState("");
  const [sourceIp, setSourceIp] = useState("");
  const [techniqueId, setTechniqueId] = useState("");
  const [tactic, setTactic] = useState("");

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<AlertDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);

  const loadAlerts = useCallback(
    async (pageIndex: number, signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const items = await listAlerts(
          {
            severity: severity || undefined,
            status: statusFilter || undefined,
            rule_id: ruleId.trim() || undefined,
            honeypot_id: honeypotId.trim() || undefined,
            source_ip: sourceIp.trim() || undefined,
            technique_id: techniqueId.trim() || undefined,
            tactic: tactic.trim() || undefined,
            skip: pageIndex * PAGE_SIZE,
            limit: PAGE_SIZE,
          },
          signal
        );
        setAlerts(items);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setError(err instanceof Error ? err.message : "Failed to load alerts.");
      } finally {
        setLoading(false);
      }
    },
    [severity, statusFilter, ruleId, honeypotId, sourceIp, techniqueId, tactic]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadAlerts(page, controller.signal);
    return () => controller.abort();
  }, [page, loadAlerts]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      setDetailError(null);
      return;
    }
    const controller = new AbortController();
    setDetailLoading(true);
    setDetailError(null);
    getAlertDetails(selectedId, controller.signal)
      .then((res) => setDetail(res))
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setDetailError(err instanceof Error ? err.message : "Failed to load alert details.");
      })
      .finally(() => setDetailLoading(false));
    return () => controller.abort();
  }, [selectedId]);

  const handleStatusChange = async (alertId: string, nextStatus: AlertStatus) => {
    setUpdatingId(alertId);
    setStatusError(null);
    try {
      await updateAlertStatus(alertId, nextStatus);
      await loadAlerts(page);
      if (selectedId === alertId) {
        const refreshed = await getAlertDetails(alertId);
        setDetail(refreshed);
      }
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : "Failed to update alert status.");
    } finally {
      setUpdatingId(null);
    }
  };

  const handleApply = (e: FormEvent) => {
    e.preventDefault();
    setPage(0);
    void loadAlerts(0);
  };

  const handleReset = () => {
    setSeverity("");
    setStatusFilter("");
    setRuleId("");
    setHoneypotId("");
    setSourceIp("");
    setTechniqueId("");
    setTactic("");
    setPage(0);
  };

  return (
    <div className="page-stack">
      <section className="card">
        <div className="card-header">
          <div>
            <h2>Alerts Management</h2>
            <p className="muted-text">
              Review detection alerts, suspected MITRE ATT&amp;CK mappings, linked evidence events,
              and analyst triage statuses.
            </p>
          </div>
          <button
            type="button"
            className="btn-secondary sensor-refresh-btn"
            onClick={() => void loadAlerts(page)}
            disabled={loading}
          >
            <RefreshCw size={14} aria-hidden="true" /> Refresh
          </button>
        </div>

        <form className="filter-bar" onSubmit={handleApply}>
          <select
            className="filter-select"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as AlertSeverity | "")}
            aria-label="Filter by severity"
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
            onChange={(e) => setStatusFilter(e.target.value as AlertStatus | "")}
            aria-label="Filter by status"
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
          </select>
          <input
            type="text"
            className="filter-input"
            placeholder="Rule ID (e.g. D002)"
            value={ruleId}
            onChange={(e) => setRuleId(e.target.value)}
            aria-label="Filter by rule ID"
          />
          <input
            type="text"
            className="filter-input"
            placeholder="Source IP"
            value={sourceIp}
            onChange={(e) => setSourceIp(e.target.value)}
            aria-label="Filter by source IP"
          />
          <input
            type="text"
            className="filter-input"
            placeholder="MITRE ID (e.g. T1110)"
            value={techniqueId}
            onChange={(e) => setTechniqueId(e.target.value)}
            aria-label="Filter by MITRE technique ID"
          />
          <input
            type="text"
            className="filter-input"
            placeholder="Tactic"
            value={tactic}
            onChange={(e) => setTactic(e.target.value)}
            aria-label="Filter by MITRE tactic"
          />
          <select
            className="filter-select"
            value={honeypotId}
            onChange={(e) => setHoneypotId(e.target.value)}
            aria-label="Filter by honeypot"
          >
            <option value="">All Honeypots</option>
            <option value="http-honeypot">http-honeypot</option>
            <option value="ssh-decoy">ssh-decoy</option>
            <option value="database-decoy">database-decoy</option>
          </select>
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
        <LoadingState message="Loading alerts from /api/v1/alerts..." />
      ) : error ? (
        <ErrorState message={error} onRetry={() => void loadAlerts(page)} />
      ) : !alerts || alerts.length === 0 ? (
        <EmptyState
          title="No alerts match the current filters"
          description="No detection alerts were returned for this query."
        />
      ) : (
        <div className={selectedId ? "soc-split-grid" : ""}>
          <section className="card table-card">
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Rule</th>
                    <th>Title</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>MITRE</th>
                    <th>Source IP</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {alerts.map((alert) => {
                    const nextOpts = NEXT_STATUS_OPTIONS[alert.status];
                    return (
                      <tr
                        key={alert.alert_id}
                        className={alert.alert_id === selectedId ? "row-selected" : ""}
                      >
                        <td className="mono">{alert.rule_id}</td>
                        <td>{alert.title}</td>
                        <td>
                          <span className={`badge severity-${alert.severity}`}>
                            {alert.severity}
                          </span>
                        </td>
                        <td>
                          <div className="status-inline">
                            <span className="badge status-pill">{alert.status}</span>
                            {nextOpts.length > 0 && (
                              <select
                                className="tm-feedback-select"
                                aria-label={`Update status for alert ${alert.alert_id}`}
                                value=""
                                disabled={updatingId === alert.alert_id}
                                onChange={(e) => {
                                  if (e.target.value) {
                                    void handleStatusChange(
                                      alert.alert_id,
                                      e.target.value as AlertStatus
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
                        <td>
                          {alert.mitre_mappings.length > 0 ? (
                            <div className="chip-list">
                              {alert.mitre_mappings.map((m) => (
                                <span
                                  key={m.technique_id}
                                  className="origin-badge origin-suspected mono"
                                >
                                  {m.technique_id}
                                </span>
                              ))}
                            </div>
                          ) : alert.mitre_classification === "deception_tripwire" ? (
                            <span className="origin-badge origin-tripwire">Tripwire</span>
                          ) : (
                            <span className="origin-badge origin-unmapped">Unmapped</span>
                          )}
                        </td>
                        <td className="mono">{alert.source_ip ?? "—"}</td>
                        <td>
                          <button
                            type="button"
                            className="mitre-expand-btn"
                            onClick={() => setSelectedId(alert.alert_id)}
                          >
                            Inspect
                          </button>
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
                Page {page + 1} · {alerts.length} shown
              </span>
              <button
                type="button"
                className="btn-secondary sensor-refresh-btn"
                disabled={alerts.length < PAGE_SIZE}
                onClick={() => setPage((p) => p + 1)}
              >
                Next <ChevronRight size={14} aria-hidden="true" />
              </button>
            </div>
          </section>

          {selectedId && (
            <aside className="card detail-panel" aria-label="Alert detail">
              <div className="detail-panel-header">
                <div>
                  <h2>Alert Detail</h2>
                  <p className="mono muted-text">{selectedId}</p>
                </div>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="Close alert detail"
                  onClick={() => setSelectedId(null)}
                >
                  <X size={16} aria-hidden="true" />
                </button>
              </div>
              {detailLoading ? (
                <LoadingState message="Loading alert details..." />
              ) : detailError ? (
                <ErrorState message={detailError} />
              ) : detail ? (
                <>
                  <p>{detail.description}</p>
                  {detail.mitre_mappings.length > 0 && (
                    <div className="detail-section">
                      <h3>MITRE ATT&amp;CK (Suspected)</h3>
                      {detail.mitre_mappings.map((m) => (
                        <div key={m.technique_id} className="alert-mitre-item">
                          <div className="alert-mitre-top">
                            <strong className="mono">
                              {m.technique_id} — {m.technique_name}
                            </strong>
                            <span className="origin-badge origin-suspected">
                              {m.mapping_status}
                            </span>
                          </div>
                          <p className="muted-text">
                            {m.tactic} ({m.tactic_id}) — {m.rationale}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}
                  {detail.unmapped_reason && (
                    <div className="alert-note-box">
                      <strong>Unmapped Reason:</strong> {detail.unmapped_reason}
                    </div>
                  )}
                  {detail.analytical_note && (
                    <div className="alert-note-box">
                      <strong>Analytical Note:</strong> {detail.analytical_note}
                    </div>
                  )}
                  <div className="detail-section">
                    <h3>Linked Events ({detail.events.length})</h3>
                    {detail.events.length === 0 ? (
                      <p className="muted-text">No linked events.</p>
                    ) : (
                      <ul className="linked-alerts-list">
                        {detail.events.map((ev) => (
                          <li key={ev.event_id} className="linked-alert-item">
                            <div className="linked-alert-row">
                              <span className="mono">{ev.event_type}</span>
                              <span className="mono muted-text">{ev.honeypot_id}</span>
                            </div>
                            <div className="mono muted-text">
                              {new Date(ev.timestamp_utc).toLocaleString()} · {ev.source_ip}
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </>
              ) : null}
            </aside>
          )}
        </div>
      )}
    </div>
  );
}
