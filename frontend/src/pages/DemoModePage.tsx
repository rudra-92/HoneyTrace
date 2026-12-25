import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Database,
  Globe,
  Loader2,
  Play,
  RefreshCw,
  ShieldAlert,
  Square,
  Store,
  Terminal,
  WifiOff,
} from "lucide-react";
import { ApiClientError } from "../api/client";
import {
  listDemoHistory,
  listDemoScenarios,
  runDemoScenarios,
} from "../api/demo";
import { listIncidents } from "../api/incidents";
import type {
  ExecutionStatus,
  ScenarioExecutionResult,
  ScenarioProtocol,
  SimulationRunSummary,
  SimulationScenarioDefinition,
} from "../types/demo";
import type { IncidentResponse } from "../types/incident";
import { EmptyState, ErrorState, LoadingState } from "../components/StateFeedback";

const SHOPKART_URL = "http://127.0.0.1:8000/";

const PROTOCOL_META: Record<
  ScenarioProtocol,
  { label: string; target: string; icon: typeof Globe; note: string }
> = {
  http: {
    label: "HTTP Honeypot",
    target: "127.0.0.1:8001",
    icon: Globe,
    note: "Real HTTP requests sent via backend runner; no external targets.",
  },
  ssh: {
    label: "SSH Decoy",
    target: "127.0.0.1:2222",
    icon: Terminal,
    note: "Real AsyncSSH sessions using dummy credentials; never runs host commands.",
  },
  database: {
    label: "Database Decoy",
    target: "127.0.0.1:8002",
    icon: Database,
    note: "simulation_no_real_db: SQL is inspected only, never executed (executed=false).",
  },
};

const PROTOCOL_ORDER: ScenarioProtocol[] = ["http", "ssh", "database"];

type ActiveTab = "lab" | "shopkart";
type ShopKartStatus = "checking" | "online" | "offline";

function generateSimulationId(): string {
  const bytes = new Uint8Array(4);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `sim-demo-${hex}`;
}

function statusBadgeLabel(status: ExecutionStatus | "idle" | "running"): string {
  if (status === "completed") return "COMPLETED";
  if (status === "partial_failure") return "PARTIAL";
  if (status === "failed") return "FAILED";
  if (status === "running") return "RUNNING";
  return "READY";
}

function formatDuration(ms: number): string {
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)}s`;
  return `${Math.round(ms)}ms`;
}

export function DemoModePage() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("lab");
  const [simulationId, setSimulationId] = useState<string>(() => generateSimulationId());

  const [scenarios, setScenarios] = useState<SimulationScenarioDefinition[]>([]);
  const [loadingScenarios, setLoadingScenarios] = useState(true);
  const [scenariosError, setScenariosError] = useState<string | null>(null);

  const [history, setHistory] = useState<SimulationRunSummary[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [historyError, setHistoryError] = useState<string | null>(null);

  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [protocolFilter, setProtocolFilter] = useState<ScenarioProtocol | "all">("all");
  const [running, setRunning] = useState(false);
  const [runningLabel, setRunningLabel] = useState<string | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [latestResultsByScenario, setLatestResultsByScenario] = useState<
    Record<string, ScenarioExecutionResult>
  >({});
  const [expandedRunId, setExpandedRunId] = useState<string | null>(null);

  const [incidents, setIncidents] = useState<IncidentResponse[]>([]);
  const [loadingIncidents, setLoadingIncidents] = useState(false);
  const [incidentsError, setIncidentsError] = useState<string | null>(null);

  // ShopKart storefront availability check (preserved)
  const [shopKartStatus, setShopKartStatus] = useState<ShopKartStatus>("checking");
  const [iframeKey, setIframeKey] = useState(0);
  const shopKartAbortRef = useRef<AbortController | null>(null);
  const runInFlightRef = useRef(false);

  const loadScenarios = useCallback(async (signal?: AbortSignal) => {
    setLoadingScenarios(true);
    setScenariosError(null);
    try {
      const items = await listDemoScenarios(undefined, signal);
      setScenarios(items);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setScenariosError(
        err instanceof ApiClientError ? err.detail : "Failed to load simulation scenarios."
      );
    } finally {
      setLoadingScenarios(false);
    }
  }, []);

  const loadHistory = useCallback(async (signal?: AbortSignal) => {
    setLoadingHistory(true);
    setHistoryError(null);
    try {
      const items = await listDemoHistory(25, signal);
      setHistory(items);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setHistoryError(
        err instanceof ApiClientError ? err.detail : "Failed to load simulation history."
      );
    } finally {
      setLoadingHistory(false);
    }
  }, []);

  const refreshIncidents = useCallback(async (simId: string, signal?: AbortSignal) => {
    setLoadingIncidents(true);
    setIncidentsError(null);
    try {
      const items = await listIncidents({ simulation_id: simId, limit: 20 }, signal);
      setIncidents(items);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setIncidentsError(
        err instanceof ApiClientError ? err.detail : "Failed to load correlated incidents."
      );
    } finally {
      setLoadingIncidents(false);
    }
  }, []);

  const checkShopKart = useCallback(async () => {
    shopKartAbortRef.current?.abort();
    const controller = new AbortController();
    shopKartAbortRef.current = controller;
    setShopKartStatus("checking");
    const timeoutId = window.setTimeout(() => controller.abort(), 3500);
    try {
      await fetch(SHOPKART_URL, {
        method: "GET",
        mode: "no-cors",
        cache: "no-store",
        signal: controller.signal,
      });
      setShopKartStatus("online");
    } catch {
      setShopKartStatus("offline");
    } finally {
      window.clearTimeout(timeoutId);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadScenarios(controller.signal);
    void loadHistory(controller.signal);
    void refreshIncidents(simulationId, controller.signal);
    void checkShopKart();
    return () => {
      controller.abort();
      shopKartAbortRef.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const groupedScenarios = useMemo(() => {
    const groups: Record<ScenarioProtocol, SimulationScenarioDefinition[]> = {
      http: [],
      ssh: [],
      database: [],
    };
    for (const s of scenarios) {
      groups[s.protocol].push(s);
    }
    return groups;
  }, [scenarios]);

  const stats = useMemo(() => {
    const totalExecutions = history.length;
    const successfulExecutions = history.filter((h) => h.status === "completed").length;
    const failedExecutions = history.filter((h) => h.status !== "completed").length;
    const latestStatus = history[0]?.status ?? null;
    return {
      totalScenarios: scenarios.length,
      httpCount: groupedScenarios.http.length,
      sshCount: groupedScenarios.ssh.length,
      dbCount: groupedScenarios.database.length,
      totalExecutions,
      successfulExecutions,
      failedExecutions,
      latestStatus,
    };
  }, [scenarios, groupedScenarios, history]);

  const toggleScenario = useCallback((id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const selectAll = useCallback(() => {
    setSelectedIds(new Set(scenarios.map((s) => s.scenario_id)));
  }, [scenarios]);

  const deselectAll = useCallback(() => {
    setSelectedIds(new Set());
  }, []);

  const selectAllInProtocol = useCallback(
    (protocol: ScenarioProtocol) => {
      setSelectedIds((prev) => {
        const next = new Set(prev);
        for (const s of groupedScenarios[protocol]) next.add(s.scenario_id);
        return next;
      });
    },
    [groupedScenarios]
  );

  const deselectAllInProtocol = useCallback(
    (protocol: ScenarioProtocol) => {
      setSelectedIds((prev) => {
        const next = new Set(prev);
        for (const s of groupedScenarios[protocol]) next.delete(s.scenario_id);
        return next;
      });
    },
    [groupedScenarios]
  );

  const executeScenarioIds = useCallback(
    async (ids: string[], label: string) => {
      if (runInFlightRef.current || ids.length === 0) return;
      runInFlightRef.current = true;
      setRunning(true);
      setRunningLabel(label);
      setRunError(null);
      try {
        const summary = await runDemoScenarios({
          scenario_ids: ids,
          simulation_id: simulationId,
        });
        setLatestResultsByScenario((prev) => {
          const next = { ...prev };
          for (const res of summary.scenario_results) {
            next[res.scenario_id] = res;
          }
          return next;
        });
        setExpandedRunId(summary.run_id);
        await Promise.all([loadHistory(), refreshIncidents(simulationId)]);
      } catch (err) {
        setRunError(
          err instanceof ApiClientError
            ? err.detail
            : "Simulation request failed. No results were fabricated."
        );
      } finally {
        runInFlightRef.current = false;
        setRunning(false);
        setRunningLabel(null);
      }
    },
    [simulationId, loadHistory, refreshIncidents]
  );

  const handleNewSimulation = useCallback(() => {
    const nextSim = generateSimulationId();
    setSimulationId(nextSim);
    setLatestResultsByScenario({});
    setRunError(null);
    void refreshIncidents(nextSim);
  }, [refreshIncidents]);

  const visibleProtocols =
    protocolFilter === "all" ? PROTOCOL_ORDER : [protocolFilter];

  return (
    <div className="page-stack">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Attack Simulation Lab</h1>
          <p className="muted-text">
            Execute genuine, loopback-only simulations against local HTTP, SSH, and Database decoys.
            All detections, alerts, and incidents come directly from the HoneyTrace backend.
          </p>
        </div>
        <div className="lab-header-actions">
          <div className="lab-sim-pill">
            <span className="muted-text">Simulation ID</span>
            <code className="mono">{simulationId}</code>
          </div>
          <button
            type="button"
            className="btn-secondary"
            onClick={handleNewSimulation}
            disabled={running}
          >
            <RefreshCw size={14} aria-hidden="true" />
            New Simulation
          </button>
        </div>
      </div>

      {/* Mode Switch Tabs */}
      <div className="lab-tabs" role="tablist" aria-label="Demo mode views">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "lab"}
          className={`lab-tab ${activeTab === "lab" ? "active" : ""}`}
          onClick={() => setActiveTab("lab")}
        >
          <ShieldAlert size={14} aria-hidden="true" />
          Multi-Vector Lab ({stats.totalScenarios})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "shopkart"}
          className={`lab-tab ${activeTab === "shopkart" ? "active" : ""}`}
          onClick={() => setActiveTab("shopkart")}
        >
          <Store size={14} aria-hidden="true" />
          ShopKart Storefront ({shopKartStatus.toUpperCase()})
        </button>
      </div>

      {activeTab === "shopkart" ? (
        <section className="card lab-shopkart-card">
          <div className="lab-shopkart-toolbar">
            <div className="lab-shopkart-meta">
              <Store size={15} aria-hidden="true" />
              <span>Embedded ShopKart Storefront</span>
              <code className="mono">{SHOPKART_URL}</code>
              <span className="badge status-pill">{shopKartStatus.toUpperCase()}</span>
            </div>
            <div className="lab-toolbar-group">
              <button
                type="button"
                className="btn-secondary"
                onClick={() => {
                  void checkShopKart();
                  setIframeKey((k) => k + 1);
                }}
              >
                <RefreshCw size={14} aria-hidden="true" />
                Reload
              </button>
              <Link to="/incidents" className="btn-secondary">
                View Incidents
              </Link>
            </div>
          </div>
          {shopKartStatus === "offline" ? (
            <div className="lab-shopkart-offline">
              <WifiOff size={22} aria-hidden="true" />
              <h3>ShopKart is offline</h3>
              <p className="muted-text">
                Start ShopKart on <code>127.0.0.1:8000</code> using its own virtual environment to
                browse the storefront here.
              </p>
            </div>
          ) : (
            <iframe
              key={iframeKey}
              src={SHOPKART_URL}
              title="ShopKart Demo Storefront"
              className="lab-shopkart-iframe"
              sandbox="allow-same-origin allow-forms allow-scripts"
            />
          )}
        </section>
      ) : (
        <>
          {/* Real Backend-Derived Statistics */}
          <div className="lab-stats-grid">
            <div className="card lab-stat-card">
              <span className="lab-stat-label">Total Scenarios</span>
              <span className="lab-stat-value mono">{stats.totalScenarios}</span>
            </div>
            <div className="card lab-stat-card">
              <span className="lab-stat-label">HTTP</span>
              <span className="lab-stat-value mono">{stats.httpCount}</span>
            </div>
            <div className="card lab-stat-card">
              <span className="lab-stat-label">SSH</span>
              <span className="lab-stat-value mono">{stats.sshCount}</span>
            </div>
            <div className="card lab-stat-card">
              <span className="lab-stat-label">Database</span>
              <span className="lab-stat-value mono">{stats.dbCount}</span>
            </div>
            <div className="card lab-stat-card">
              <span className="lab-stat-label">Executions</span>
              <span className="lab-stat-value mono">{stats.totalExecutions}</span>
            </div>
            <div className="card lab-stat-card">
              <span className="lab-stat-label">Successful</span>
              <span className="lab-stat-value mono">{stats.successfulExecutions}</span>
            </div>
            <div className="card lab-stat-card">
              <span className="lab-stat-label">Failed / Partial</span>
              <span className="lab-stat-value mono">{stats.failedExecutions}</span>
            </div>
            <div className="card lab-stat-card">
              <span className="lab-stat-label">Latest Status</span>
              <span className="lab-stat-value mono">
                {stats.latestStatus ? statusBadgeLabel(stats.latestStatus) : "NONE"}
              </span>
            </div>
          </div>

          {/* Selection & Execution Toolbar */}
          <section className="card lab-controls-bar">
            <div className="lab-toolbar-group">
              <button
                type="button"
                className={`btn-filter ${protocolFilter === "all" ? "active" : ""}`}
                onClick={() => setProtocolFilter("all")}
              >
                All ({stats.totalScenarios})
              </button>
              {PROTOCOL_ORDER.map((proto) => (
                <button
                  key={proto}
                  type="button"
                  className={`btn-filter ${protocolFilter === proto ? "active" : ""}`}
                  onClick={() => setProtocolFilter(proto)}
                >
                  {PROTOCOL_META[proto].label} ({groupedScenarios[proto].length})
                </button>
              ))}
            </div>

            <div className="lab-toolbar-group">
              <button
                type="button"
                className="btn-secondary"
                onClick={selectAll}
                disabled={running || scenarios.length === 0}
              >
                Select All
              </button>
              <button
                type="button"
                className="btn-secondary"
                onClick={deselectAll}
                disabled={running || selectedIds.size === 0}
              >
                Deselect All
              </button>
              <button
                type="button"
                className="btn-primary"
                onClick={() =>
                  void executeScenarioIds(
                    Array.from(selectedIds),
                    `Running ${selectedIds.size} selected scenario(s)…`
                  )
                }
                disabled={running || selectedIds.size === 0}
                aria-busy={running}
              >
                {running ? (
                  <>
                    <Loader2 size={14} className="ai-spin" aria-hidden="true" />
                    {runningLabel ?? "Running…"}
                  </>
                ) : (
                  <>
                    <Play size={14} aria-hidden="true" />
                    Run Selected ({selectedIds.size})
                  </>
                )}
              </button>
            </div>
          </section>

          {runError && (
            <div className="notice-banner warning-banner" role="alert">
              <span>{runError}</span>
            </div>
          )}

          {/* Scenario Sections */}
          {loadingScenarios ? (
            <LoadingState message="Loading simulation scenarios from backend..." />
          ) : scenariosError ? (
            <ErrorState message={scenariosError} onRetry={() => void loadScenarios()} />
          ) : (
            visibleProtocols.map((protocol) => {
              const meta = PROTOCOL_META[protocol];
              const Icon = meta.icon;
              const items = groupedScenarios[protocol];
              const selectedInGroup = items.filter((s) => selectedIds.has(s.scenario_id)).length;
              return (
                <section key={protocol} className="lab-protocol-section">
                  <div className="lab-section-header">
                    <div>
                      <h2 className="lab-section-title">
                        <Icon size={16} aria-hidden="true" />
                        {meta.label} — {items.length} scenarios
                      </h2>
                      <p className="muted-text lab-section-note">
                        Target: <code className="mono">{meta.target}</code> · {meta.note}
                      </p>
                    </div>
                    <div className="lab-toolbar-group">
                      <span className="muted-text mono">
                        {selectedInGroup}/{items.length} selected
                      </span>
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => selectAllInProtocol(protocol)}
                        disabled={running}
                      >
                        Select {protocol.toUpperCase()}
                      </button>
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => deselectAllInProtocol(protocol)}
                        disabled={running || selectedInGroup === 0}
                      >
                        Clear {protocol.toUpperCase()}
                      </button>
                    </div>
                  </div>

                  <div className="lab-cards-grid">
                    {items.map((scenario) => {
                      const isSelected = selectedIds.has(scenario.scenario_id);
                      const result = latestResultsByScenario[scenario.scenario_id];
                      const cardStatus =
                        running && runningLabel?.includes(scenario.name)
                          ? "running"
                          : result?.status ?? "idle";
                      return (
                        <article
                          key={scenario.scenario_id}
                          className={`card lab-scenario-card ${isSelected ? "selected" : ""}`}
                        >
                          <div className="lab-card-top">
                            <button
                              type="button"
                              className="lab-checkbox-btn"
                              aria-pressed={isSelected}
                              aria-label={`Select ${scenario.name}`}
                              onClick={() => toggleScenario(scenario.scenario_id)}
                              disabled={running}
                            >
                              {isSelected ? <CheckSquare size={16} /> : <Square size={16} />}
                            </button>
                            <div className="lab-card-heading">
                              <h3>{scenario.name}</h3>
                              <code className="mono muted-text">{scenario.scenario_id}</code>
                            </div>
                            <span className="badge status-pill">
                              {statusBadgeLabel(cardStatus)}
                            </span>
                          </div>

                          <p className="lab-card-desc">{scenario.description}</p>

                          <div className="lab-card-meta">
                            <span>
                              Rule: <strong className="mono">{scenario.expected_rule_id}</strong>
                            </span>
                            <span>
                              Severity:{" "}
                              <strong className="mono">
                                {scenario.expected_severity.toUpperCase()}
                              </strong>
                            </span>
                            <span>
                              Target: <code className="mono">{scenario.target}</code>
                            </span>
                            {scenario.mitre_technique_id && (
                              <span>
                                MITRE:{" "}
                                <code className="mono">{scenario.mitre_technique_id}</code>
                              </span>
                            )}
                          </div>

                          {result && (
                            <div className="lab-card-result mono">
                              {result.actions_succeeded}/{result.actions_attempted} ok ·{" "}
                              {formatDuration(result.duration_ms)}
                              {result.error ? ` · ${result.error}` : ""}
                            </div>
                          )}

                          <div className="lab-card-footer">
                            <button
                              type="button"
                              className="btn-secondary lab-run-one-btn"
                              disabled={running}
                              onClick={() =>
                                void executeScenarioIds(
                                  [scenario.scenario_id],
                                  `Running ${scenario.name}…`
                                )
                              }
                            >
                              <Play size={13} aria-hidden="true" />
                              Run Simulation
                            </button>
                          </div>
                        </article>
                      );
                    })}
                  </div>
                </section>
              );
            })
          )}

          {/* Correlated Incidents for Active Simulation */}
          <section className="card lab-incidents-card">
            <div className="lab-section-header">
              <div>
                <h2 className="lab-section-title">Correlated Incidents ({simulationId})</h2>
                <p className="muted-text lab-section-note">
                  Real incidents correlated from alerts across distinct honeypots.
                </p>
              </div>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => void refreshIncidents(simulationId)}
                disabled={loadingIncidents}
              >
                <RefreshCw size={14} aria-hidden="true" />
                Refresh Incidents
              </button>
            </div>
            {incidentsError ? (
              <ErrorState
                message={incidentsError}
                onRetry={() => void refreshIncidents(simulationId)}
              />
            ) : incidents.length === 0 ? (
              <EmptyState
                title="No incidents yet for this simulation"
                description="Run scenarios across at least two distinct honeypots (e.g., HTTP + Database) to trigger cross-honeypot correlation."
              />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Incident</th>
                      <th>Severity</th>
                      <th>Alerts</th>
                      <th>Honeypots</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {incidents.map((inc) => (
                      <tr key={inc.incident_id}>
                        <td>{inc.title}</td>
                        <td className="mono">{inc.severity.toUpperCase()}</td>
                        <td className="mono">{inc.alert_count}</td>
                        <td className="mono">{inc.honeypot_ids.join(", ")}</td>
                        <td>
                          <Link
                            to={`/incidents/${inc.incident_id}`}
                            className="table-link"
                          >
                            Investigate
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Execution History */}
          <section className="card lab-history-card">
            <div className="lab-section-header">
              <div>
                <h2 className="lab-section-title">Execution History</h2>
                <p className="muted-text lab-section-note">
                  Recent simulation runs returned by <code>GET /api/v1/demo/history</code>.
                </p>
              </div>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => void loadHistory()}
                disabled={loadingHistory}
              >
                <RefreshCw size={14} aria-hidden="true" />
                Refresh History
              </button>
            </div>

            {loadingHistory ? (
              <LoadingState message="Loading execution history..." />
            ) : historyError ? (
              <ErrorState message={historyError} onRetry={() => void loadHistory()} />
            ) : history.length === 0 ? (
              <EmptyState
                title="No simulation runs recorded yet"
                description="Select one or more scenarios above and click Run Selected to execute real traffic against local decoys."
              />
            ) : (
              <div className="lab-history-list">
                {history.map((run) => {
                  const isExpanded = expandedRunId === run.run_id;
                  return (
                    <div key={run.run_id} className="lab-history-item">
                      <button
                        type="button"
                        className="lab-history-row"
                        onClick={() =>
                          setExpandedRunId(isExpanded ? null : run.run_id)
                        }
                        aria-expanded={isExpanded}
                      >
                        <span className="lab-history-chevron">
                          {isExpanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                        </span>
                        <code className="mono">{run.simulation_id}</code>
                        <span className="muted-text mono">
                          {new Date(run.started_at).toLocaleString()}
                        </span>
                        <span className="mono">{run.total_scenarios} scenarios</span>
                        <span className="mono">
                          {run.completed_scenarios} ok / {run.failed_scenarios + run.partial_failure_scenarios} fail
                        </span>
                        <span className="mono">{formatDuration(run.duration_ms)}</span>
                        <span className="badge status-pill">
                          {statusBadgeLabel(run.status)}
                        </span>
                      </button>

                      {isExpanded && (
                        <div className="lab-history-detail">
                          <div className="lab-history-artifacts mono muted-text">
                            Events: {run.events_for_simulation} · Alerts:{" "}
                            {run.alerts_for_simulation} · Incidents:{" "}
                            {run.incidents_for_simulation}
                          </div>
                          {run.scenario_results.map((sr) => (
                            <div key={sr.scenario_id} className="lab-history-scenario">
                              <div className="lab-history-scenario-head">
                                <strong className="mono">{sr.scenario_id}</strong>
                                <span className="muted-text">
                                  {sr.actions_succeeded}/{sr.actions_attempted} actions ok ·{" "}
                                  {formatDuration(sr.duration_ms)}
                                </span>
                                <span className="badge status-pill">
                                  {statusBadgeLabel(sr.status)}
                                </span>
                              </div>
                              <ul className="lab-outcomes-list mono">
                                {sr.outcomes.map((o, idx) => (
                                  <li key={`${sr.scenario_id}-${idx}`}>
                                    [{o.status.toUpperCase()}] {o.action} → {o.detail}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
