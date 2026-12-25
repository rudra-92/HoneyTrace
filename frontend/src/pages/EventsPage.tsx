import { FormEvent, useCallback, useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, RefreshCw, Search, X } from "lucide-react";
import { getEventById, listEvents } from "../api/events";
import { EmptyState, ErrorState, LoadingState } from "../components/StateFeedback";
import type { EventResponse, EventSeverity } from "../types/event";

const PAGE_SIZE = 20;

function toUtcIso(localDateTime: string): string | undefined {
  if (!localDateTime.trim()) {
    return undefined;
  }
  const d = new Date(localDateTime);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

export function EventsPage() {
  const [events, setEvents] = useState<EventResponse[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(0);

  const [q, setQ] = useState("");
  const [sourceIp, setSourceIp] = useState("");
  const [honeypotId, setHoneypotId] = useState("");
  const [eventType, setEventType] = useState("");
  const [severity, setSeverity] = useState<EventSeverity | "">("");
  const [fromLocal, setFromLocal] = useState("");
  const [toLocal, setToLocal] = useState("");

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<EventResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const loadEvents = useCallback(
    async (pageIndex: number, signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const items = await listEvents(
          {
            q: q.trim() || undefined,
            source_ip: sourceIp.trim() || undefined,
            honeypot_id: honeypotId.trim() || undefined,
            event_type: eventType.trim() || undefined,
            severity: severity || undefined,
            from_ts: toUtcIso(fromLocal),
            to_ts: toUtcIso(toLocal),
            skip: pageIndex * PAGE_SIZE,
            limit: PAGE_SIZE,
          },
          signal
        );
        setEvents(items);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setError(err instanceof Error ? err.message : "Failed to load events.");
      } finally {
        setLoading(false);
      }
    },
    [q, sourceIp, honeypotId, eventType, severity, fromLocal, toLocal]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadEvents(page, controller.signal);
    return () => controller.abort();
  }, [page, loadEvents]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      setDetailError(null);
      return;
    }
    const controller = new AbortController();
    setDetailLoading(true);
    setDetailError(null);
    getEventById(selectedId, controller.signal)
      .then((res) => setDetail(res))
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setDetailError(err instanceof Error ? err.message : "Failed to load event details.");
      })
      .finally(() => setDetailLoading(false));
    return () => controller.abort();
  }, [selectedId]);

  const handleApply = (e: FormEvent) => {
    e.preventDefault();
    setPage(0);
    void loadEvents(0);
  };

  const handleReset = () => {
    setQ("");
    setSourceIp("");
    setHoneypotId("");
    setEventType("");
    setSeverity("");
    setFromLocal("");
    setToLocal("");
    setPage(0);
  };

  return (
    <div className="page-stack">
      <section className="card">
        <div className="card-header">
          <div>
            <h2>Events Explorer</h2>
            <p className="muted-text">
              Search and inspect sanitized honeypot telemetry ingested by HoneyTrace. Secrets and
              synthetic honeytokens are redacted prior to persistence.
            </p>
          </div>
          <button
            type="button"
            className="btn-secondary sensor-refresh-btn"
            onClick={() => void loadEvents(page)}
            disabled={loading}
          >
            <RefreshCw size={14} aria-hidden="true" /> Refresh
          </button>
        </div>

        <form className="filter-bar" onSubmit={handleApply}>
          <input
            type="text"
            className="filter-input"
            placeholder="Search (event type, IP, sensor, session)..."
            value={q}
            onChange={(e) => setQ(e.target.value)}
            aria-label="Search events"
          />
          <input
            type="text"
            className="filter-input"
            placeholder="Source IP"
            value={sourceIp}
            onChange={(e) => setSourceIp(e.target.value)}
            aria-label="Filter by source IP"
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
          <input
            type="text"
            className="filter-input"
            placeholder="Event type"
            value={eventType}
            onChange={(e) => setEventType(e.target.value)}
            aria-label="Filter by event type"
          />
          <select
            className="filter-select"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as EventSeverity | "")}
            aria-label="Filter by severity"
          >
            <option value="">All Severities</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
          <input
            type="datetime-local"
            className="filter-input"
            value={fromLocal}
            onChange={(e) => setFromLocal(e.target.value)}
            aria-label="From timestamp"
            title="From timestamp"
          />
          <input
            type="datetime-local"
            className="filter-input"
            value={toLocal}
            onChange={(e) => setToLocal(e.target.value)}
            aria-label="To timestamp"
            title="To timestamp"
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
      </section>

      {loading ? (
        <LoadingState message="Loading events from /api/v1/events..." />
      ) : error ? (
        <ErrorState message={error} onRetry={() => void loadEvents(page)} />
      ) : !events || events.length === 0 ? (
        <EmptyState
          title="No matching events"
          description="No ingested honeypot events matched the current filters."
        />
      ) : (
        <div className={selectedId ? "soc-split-grid" : ""}>
          <section className="card table-card">
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Honeypot</th>
                    <th>Event Type</th>
                    <th>Source IP</th>
                    <th>Severity</th>
                    <th>Indicators</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((ev) => (
                    <tr
                      key={ev.event_id}
                      className={ev.event_id === selectedId ? "row-selected" : ""}
                    >
                      <td className="mono">{new Date(ev.timestamp_utc).toLocaleString()}</td>
                      <td className="mono">{ev.honeypot_id}</td>
                      <td className="mono">{ev.event_type}</td>
                      <td className="mono">{ev.source_ip}</td>
                      <td>
                        <span className={`badge severity-${ev.severity}`}>{ev.severity}</span>
                      </td>
                      <td>{ev.threat_indicators.length}</td>
                      <td>
                        <button
                          type="button"
                          className="mitre-expand-btn"
                          onClick={() => setSelectedId(ev.event_id)}
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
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
                Page {page + 1} · {events.length} shown
              </span>
              <button
                type="button"
                className="btn-secondary sensor-refresh-btn"
                disabled={events.length < PAGE_SIZE}
                onClick={() => setPage((p) => p + 1)}
              >
                Next <ChevronRight size={14} aria-hidden="true" />
              </button>
            </div>
          </section>

          {selectedId && (
            <aside className="card detail-panel" aria-label="Event details">
              <div className="detail-panel-header">
                <div>
                  <h2>Event Detail</h2>
                  <p className="mono muted-text">{selectedId}</p>
                </div>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="Close event detail"
                  onClick={() => setSelectedId(null)}
                >
                  <X size={16} aria-hidden="true" />
                </button>
              </div>
              {detailLoading ? (
                <LoadingState message="Loading event details..." />
              ) : detailError ? (
                <ErrorState message={detailError} />
              ) : detail ? (
                <>
                  <dl className="detail-kv-grid">
                    <div>
                      <dt>Honeypot</dt>
                      <dd className="mono">{detail.honeypot_id}</dd>
                    </div>
                    <div>
                      <dt>Event Type</dt>
                      <dd className="mono">{detail.event_type}</dd>
                    </div>
                    <div>
                      <dt>Source IP</dt>
                      <dd className="mono">{detail.source_ip}</dd>
                    </div>
                    <div>
                      <dt>Session ID</dt>
                      <dd className="mono">{detail.session_id ?? "None"}</dd>
                    </div>
                    <div>
                      <dt>Severity</dt>
                      <dd>
                        <span className={`badge severity-${detail.severity}`}>
                          {detail.severity}
                        </span>
                      </dd>
                    </div>
                    <div>
                      <dt>Timestamp (UTC)</dt>
                      <dd className="mono">{new Date(detail.timestamp_utc).toISOString()}</dd>
                    </div>
                  </dl>
                  <div className="detail-section">
                    <h3>Sanitized Details (JSON)</h3>
                    <pre className="json-box mono">
                      {JSON.stringify(detail.details ?? {}, null, 2)}
                    </pre>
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
