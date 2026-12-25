import { useMemo } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  Bell,
  FileText,
  Fingerprint,
  KeyRound,
  List,
  ShieldAlert,
} from "lucide-react";
import { listAlerts } from "../api/alerts";
import { listIncidents } from "../api/incidents";
import { listSensorsHealth } from "../api/sensors";
import { getSystemSummary } from "../api/summary";
import { ErrorState, LoadingState } from "../components/StateFeedback";
import { useAsyncResource } from "../hooks/useAsyncResource";

export function OverviewPage() {
  const summaryState = useAsyncResource((s) => getSystemSummary(s), []);
  const sensorsState = useAsyncResource((s) => listSensorsHealth(s), []);
  const recentIncidentsState = useAsyncResource((s) => listIncidents({ limit: 5 }, s), []);
  const highAlertsState = useAsyncResource(
    async (s) => {
      const [critical, high] = await Promise.all([
        listAlerts({ severity: "critical", limit: 5 }, s),
        listAlerts({ severity: "high", limit: 5 }, s),
      ]);
      return [...critical, ...high]
        .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
        .slice(0, 5);
    },
    []
  );

  const loading =
    summaryState.loading ||
    sensorsState.loading ||
    recentIncidentsState.loading ||
    highAlertsState.loading;

  const error =
    summaryState.error ||
    sensorsState.error ||
    recentIncidentsState.error ||
    highAlertsState.error;

  const sensorCounts = useMemo(() => {
    const list = sensorsState.data ?? [];
    return {
      online: list.filter((s) => s.status === "online").length,
      total: list.length,
    };
  }, [sensorsState.data]);

  const summary = summaryState.data;
  const maxSev = Math.max(1, summary?.total_alerts ?? 0);

  return (
    <div className="page-stack">
      <section className="card">
        <h2>Security Operations Overview</h2>
        <p className="muted-text">
          Exact PostgreSQL totals, active sensor telemetry, recent correlated incidents, and
          high/critical alerts.
        </p>
      </section>

      {loading && <LoadingState message="Loading live HoneyTrace telemetry..." />}

      {!loading && error && (
        <ErrorState
          message={error}
          onRetry={() => {
            summaryState.refetch();
            sensorsState.refetch();
            recentIncidentsState.refetch();
            highAlertsState.refetch();
          }}
        />
      )}

      {!loading && !error && summary && (
        <>
          <section className="grid-cards">
            <div className="card stat-card">
              <div className="stat-header">
                <List size={15} aria-hidden="true" />
                <span>Events</span>
              </div>
              <div className="stat-value">{summary.total_events}</div>
              <Link className="card-link" to="/events">
                Open Events Explorer →
              </Link>
            </div>

            <div className="card stat-card">
              <div className="stat-header">
                <Bell size={15} aria-hidden="true" />
                <span>Alerts</span>
              </div>
              <div className="stat-value">{summary.total_alerts}</div>
              <Link className="card-link" to="/alerts">
                Open Alerts →
              </Link>
            </div>

            <div className="card stat-card">
              <div className="stat-header">
                <ShieldAlert size={15} aria-hidden="true" />
                <span>Incidents</span>
              </div>
              <div className="stat-value">{summary.total_incidents}</div>
              <Link className="card-link" to="/incidents">
                Open Incidents →
              </Link>
            </div>

            <div className="card stat-card">
              <div className="stat-header">
                <KeyRound size={15} aria-hidden="true" />
                <span>Honeytokens</span>
              </div>
              <div className="stat-value">{summary.total_honeytokens}</div>
              <Link className="card-link" to="/honeytokens">
                Manage Tokens →
              </Link>
            </div>

            <div className="card stat-card">
              <div className="stat-header">
                <Fingerprint size={15} aria-hidden="true" />
                <span>Fingerprints</span>
              </div>
              <div className="stat-value">{summary.total_fingerprints}</div>
              <Link className="card-link" to="/threat-memory">
                Open Threat Memory →
              </Link>
            </div>

            <div className="card stat-card">
              <div className="stat-header">
                <Activity size={15} aria-hidden="true" />
                <span>Sensors Online</span>
              </div>
              <div className="stat-value">
                {sensorCounts.online} / {sensorCounts.total}
              </div>
              <Link className="card-link" to="/honeypot-health">
                Honeypot Health →
              </Link>
            </div>

            <div className="card stat-card">
              <div className="stat-header">
                <FileText size={15} aria-hidden="true" />
                <span>AI Reports</span>
              </div>
              <div className="stat-value">{summary.total_ai_reports}</div>
              <Link className="card-link" to="/attack-journey">
                Investigate →
              </Link>
            </div>
          </section>

          <section className="card">
            <h3>Alert Severity Distribution</h3>
            <div className="overview-sev-bars">
              {(["critical", "high", "medium", "low"] as const).map((sev) => {
                const count = summary.alerts_by_severity[sev];
                const pct = Math.round((count / maxSev) * 100);
                return (
                  <div key={sev} className="overview-sev-row">
                    <span className={`badge severity-${sev}`}>{sev}</span>
                    <div className="tm-score-bar-track">
                      <div
                        className="tm-score-bar-fill"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                    <span className="mono">{count}</span>
                  </div>
                );
              })}
            </div>
          </section>

          <section className="card">
            <div className="card-header">
              <h3>Recent Incidents (Latest 5)</h3>
              <Link className="card-link" to="/incidents">
                View All →
              </Link>
            </div>
            {(recentIncidentsState.data ?? []).length === 0 ? (
              <p className="muted-text">No correlated incidents recorded yet.</p>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Incident</th>
                      <th>Severity</th>
                      <th>Status</th>
                      <th>Source IP</th>
                      <th>Honeypots</th>
                      <th>Last Seen</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(recentIncidentsState.data ?? []).map((inc) => (
                      <tr key={inc.incident_id}>
                        <td>{inc.title}</td>
                        <td>
                          <span className={`badge severity-${inc.severity}`}>{inc.severity}</span>
                        </td>
                        <td>
                          <span className="badge status-pill">{inc.status}</span>
                        </td>
                        <td className="mono">{inc.source_ip}</td>
                        <td className="mono">{inc.honeypot_ids.join(", ")}</td>
                        <td className="mono">{new Date(inc.last_seen).toLocaleString()}</td>
                        <td>
                          <Link className="card-link" to={`/incidents/${inc.incident_id}`}>
                            Investigate →
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="card">
            <div className="card-header">
              <h3>Recent High / Critical Alerts (Latest 5)</h3>
              <Link className="card-link" to="/alerts">
                View All →
              </Link>
            </div>
            {(highAlertsState.data ?? []).length === 0 ? (
              <p className="muted-text">No high or critical alerts recorded.</p>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Rule</th>
                      <th>Title</th>
                      <th>Severity</th>
                      <th>Honeypot</th>
                      <th>Source IP</th>
                      <th>Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(highAlertsState.data ?? []).map((alert) => (
                      <tr key={alert.alert_id}>
                        <td className="mono">{alert.rule_id}</td>
                        <td>{alert.title}</td>
                        <td>
                          <span className={`badge severity-${alert.severity}`}>{alert.severity}</span>
                        </td>
                        <td className="mono">{alert.honeypot_id}</td>
                        <td className="mono">{alert.source_ip ?? "—"}</td>
                        <td className="mono">{new Date(alert.created_at).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
