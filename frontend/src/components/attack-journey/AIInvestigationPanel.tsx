import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Clock,
  FileText,
  Loader2,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { listAIProviders } from "../../api/aiProviders";
import { ApiClientError } from "../../api/client";
import {
  analyzeIncident,
  getInvestigationReport,
  listIncidentReports,
} from "../../api/investigationReports";
import type { AIProviderId, AIProviderStatusResponse } from "../../types/aiProvider";
import type { EvidenceAlert } from "../../types/evidence";
import type { InvestigationReportResponse } from "../../types/investigationReport";
import { EmptyState, ErrorState, LoadingState } from "../StateFeedback";

interface AIInvestigationPanelProps {
  incidentId: string;
  alertsById: Map<string, EvidenceAlert>;
  availableEventIds: Set<string>;
  onSelectEventInJourney: (eventId: string) => void;
}

function formatErrorGuidance(err: unknown): { title: string; detail: string; hint: string } {
  if (err instanceof ApiClientError) {
    if (err.status === 429) {
      const retryNote = err.retryAfter
        ? ` Retry after ${err.retryAfter}s.`
        : " Wait briefly before retrying.";
      return {
        title: "AI Provider Rate Limit Exceeded (HTTP 429)",
        detail: `${err.detail}${retryNote}`,
        hint: "HoneyTrace does not retry automatically and never falls back to a mock or different provider.",
      };
    }
    if (err.status === 503) {
      return {
        title: "AI Provider Unavailable or Not Configured (HTTP 503)",
        detail: err.detail,
        hint: "Check AI_PROVIDER and API key settings on the backend server before retrying.",
      };
    }
    if (err.status === 504) {
      return {
        title: "AI Provider Timed Out (HTTP 504)",
        detail: err.detail,
        hint: "The provider did not respond in time. Wait a moment and manually retry when ready.",
      };
    }
    if (err.status === 502) {
      return {
        title: "AI Provider or Validation Error (HTTP 502)",
        detail: err.detail,
        hint: "No fabricated report was saved. Previous successful reports remain intact.",
      };
    }
    return {
      title: `Request Failed (HTTP ${err.status || "Network"})`,
      detail: err.detail,
      hint: "Please verify backend connectivity and retry manually.",
    };
  }
  return {
    title: "AI Analysis Failed",
    detail: err instanceof Error ? err.message : "An unexpected error occurred.",
    hint: "Previous successful reports remain intact.",
  };
}

export function AIInvestigationPanel({
  incidentId,
  alertsById,
  availableEventIds,
  onSelectEventInJourney,
}: AIInvestigationPanelProps) {
  const [reports, setReports] = useState<InvestigationReportResponse[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [historyError, setHistoryError] = useState<string | null>(null);

  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);
  const [activeReport, setActiveReport] = useState<InvestigationReportResponse | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const [analyzing, setAnalyzing] = useState(false);
  const [analyzeError, setAnalyzeError] = useState<{
    title: string;
    detail: string;
    hint: string;
  } | null>(null);
  const analyzeInFlightRef = useRef(false);

  const [providers, setProviders] = useState<AIProviderStatusResponse[]>([]);
  const [selectedProviderId, setSelectedProviderId] = useState<AIProviderId | "">("");
  const [selectedModelId, setSelectedModelId] = useState<string>("");

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const items = await listAIProviders(controller.signal);
        setProviders(items);
        const def = items.find((p) => p.is_default_provider) ?? items[0];
        if (def) {
          setSelectedProviderId(def.provider_id);
          setSelectedModelId(def.selected_model || def.default_model);
        }
      } catch {
        // Leave provider list empty; analyze still falls back to backend default safely.
      }
    })();
    return () => controller.abort();
  }, []);

  const selectedProvider = providers.find((p) => p.provider_id === selectedProviderId) ?? null;

  const loadHistory = useCallback(
    async (selectFirst = false, signal?: AbortSignal) => {
      setLoadingHistory(true);
      setHistoryError(null);
      try {
        const items = await listIncidentReports(incidentId, { skip: 0, limit: 50 }, signal);
        setReports(items);
        const first = items[0];
        if (first && (selectFirst || !selectedReportId)) {
          setSelectedReportId(first.report_id);
          setActiveReport(first);
        } else if (items.length === 0) {
          setSelectedReportId(null);
          setActiveReport(null);
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setHistoryError(
          err instanceof ApiClientError ? err.detail : "Failed to load AI investigation reports."
        );
      } finally {
        setLoadingHistory(false);
      }
    },
    [incidentId, selectedReportId]
  );

  useEffect(() => {
    const controller = new AbortController();
    setSelectedReportId(null);
    setActiveReport(null);
    setAnalyzeError(null);
    void loadHistory(true, controller.signal);
    return () => controller.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [incidentId]);

  const handleSelectReport = useCallback(
    async (reportId: string) => {
      setSelectedReportId(reportId);
      setDetailError(null);
      setLoadingDetail(true);
      try {
        const fetched = await getInvestigationReport(reportId, incidentId);
        setActiveReport(fetched);
      } catch (err) {
        setDetailError(
          err instanceof ApiClientError
            ? err.detail
            : "Failed to retrieve the selected investigation report."
        );
      } finally {
        setLoadingDetail(false);
      }
    },
    [incidentId]
  );

  const handleAnalyze = useCallback(async () => {
    if (analyzeInFlightRef.current) {
      return;
    }
    analyzeInFlightRef.current = true;
    setAnalyzing(true);
    setAnalyzeError(null);
    try {
      const overrideBody =
        selectedProviderId
          ? {
              provider: selectedProviderId,
              ...(selectedModelId ? { model: selectedModelId } : {}),
            }
          : undefined;
      const created = await analyzeIncident(incidentId, undefined, undefined, overrideBody);
      setActiveReport(created);
      setSelectedReportId(created.report_id);
      setDetailError(null);
      const refreshed = await listIncidentReports(incidentId, { skip: 0, limit: 50 });
      setReports(refreshed);
    } catch (err) {
      setAnalyzeError(formatErrorGuidance(err));
    } finally {
      analyzeInFlightRef.current = false;
      setAnalyzing(false);
    }
  }, [incidentId, selectedProviderId, selectedModelId]);

  const content = activeReport?.report_content ?? null;

  return (
    <div className="ai-panel-stack">
      <section className="card ai-header-card">
        <div className="ai-header-row">
          <div>
            <h2 className="ai-title">
              <Sparkles size={18} aria-hidden="true" />
              AI-Assisted Investigation
            </h2>
            <p className="muted-text">
              Manually invoke the configured AI provider using strictly sanitized incident evidence.
              Reports are persisted and never auto-regenerated.
            </p>
          </div>
          <button
            type="button"
            className="btn-primary ai-analyze-btn"
            onClick={() => void handleAnalyze()}
            disabled={analyzing}
            aria-busy={analyzing}
          >
            {analyzing ? (
              <>
                <Loader2 size={15} className="ai-spin" aria-hidden="true" />
                Analyzing…
              </>
            ) : (
              <>
                <Bot size={15} aria-hidden="true" />
                Analyze Incident
              </>
            )}
          </button>
        </div>

        {providers.length > 0 && (
          <div className="ai-provider-selector-row">
            <label className="ai-select-field">
              <span className="muted-text">Provider</span>
              <select
                className="form-select mono"
                value={selectedProviderId}
                disabled={analyzing}
                onChange={(e) => {
                  const nextId = e.target.value as AIProviderId;
                  setSelectedProviderId(nextId);
                  const nextProv = providers.find((p) => p.provider_id === nextId);
                  setSelectedModelId(nextProv ? nextProv.selected_model || nextProv.default_model : "");
                }}
              >
                {providers.map((p) => (
                  <option key={p.provider_id} value={p.provider_id}>
                    {p.display_name} ({p.api_key_configured ? "configured" : "missing key"})
                  </option>
                ))}
              </select>
            </label>

            <label className="ai-select-field">
              <span className="muted-text">Model</span>
              <select
                className="form-select mono"
                value={selectedModelId}
                disabled={analyzing || !selectedProvider}
                onChange={(e) => setSelectedModelId(e.target.value)}
              >
                {(selectedProvider?.models ?? []).map((m) => (
                  <option key={m.model_id} value={m.model_id}>
                    {m.display_name} ({m.model_id})
                  </option>
                ))}
              </select>
            </label>

            <div className="ai-active-selection mono muted-text">
              Target: {selectedProviderId || "backend-default"} / {selectedModelId || "default"}
            </div>
          </div>
        )}

        {analyzeError && (
          <div className="notice-banner warning-banner ai-error-banner" role="alert">
            <AlertTriangle size={18} aria-hidden="true" />
            <div>
              <strong>{analyzeError.title}</strong>
              <p>{analyzeError.detail}</p>
              <p className="ai-error-hint">{analyzeError.hint}</p>
            </div>
          </div>
        )}
      </section>

      {loadingHistory ? (
        <LoadingState message="Loading AI investigation report history..." />
      ) : historyError ? (
        <ErrorState message={historyError} onRetry={() => void loadHistory(false)} />
      ) : (
        <div className="ai-layout-grid">
          <aside className="card ai-history-card" aria-label="AI report history">
            <div className="ai-history-header">
              <h3>Report History</h3>
              <span className="badge status-pill">{reports.length}</span>
            </div>

            {reports.length === 0 ? (
              <p className="muted-text ai-history-empty">
                No AI investigation reports exist for this incident yet. Click{" "}
                <strong>Analyze Incident</strong> to generate the first report.
              </p>
            ) : (
              <ul className="ai-history-list">
                {reports.map((rep) => {
                  const isSelected = rep.report_id === selectedReportId;
                  return (
                    <li key={rep.report_id}>
                      <button
                        type="button"
                        className={`ai-history-item${isSelected ? " active" : ""}`}
                        onClick={() => void handleSelectReport(rep.report_id)}
                        aria-current={isSelected ? "true" : undefined}
                      >
                        <div className="ai-history-top">
                          <span className={`badge severity-${rep.risk_level ?? "medium"}`}>
                            {rep.risk_level ?? "n/a"}
                          </span>
                          <span className="badge ai-real-badge">{rep.provider}</span>
                        </div>
                        <div className="ai-history-model mono">
                          {rep.provider} · {rep.model}
                        </div>
                        <div className="ai-history-meta muted-text">
                          <Clock size={12} aria-hidden="true" />
                          <span>{new Date(rep.created_at).toLocaleString()}</span>
                        </div>
                        {rep.confidence && (
                          <div className="ai-history-meta muted-text">
                            Confidence: <strong>{rep.confidence}</strong>
                          </div>
                        )}
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </aside>

          <div className="ai-report-column">
            {loadingDetail ? (
              <LoadingState message="Loading selected investigation report..." />
            ) : detailError ? (
              <ErrorState
                message={detailError}
                onRetry={
                  selectedReportId ? () => void handleSelectReport(selectedReportId) : undefined
                }
              />
            ) : !activeReport || !content ? (
              <EmptyState
                title="No AI report selected"
                description="Generate a new AI investigation report or select one from the report history."
              />
            ) : (
              <div className="ai-report-stack">
                <section className="card">
                  <div className="ai-report-meta-row">
                    <div>
                      <h3>Investigation Summary</h3>
                      <p className="mono muted-text">
                        Report ID: {activeReport.report_id} ·{" "}
                        {new Date(activeReport.created_at).toLocaleString()}
                      </p>
                    </div>
                    <div className="timeline-badges">
                      <span className={`badge severity-${content.risk_assessment.level}`}>
                        Risk: {content.risk_assessment.level}
                      </span>
                      <span className="badge status-pill">
                        Confidence: {content.risk_assessment.confidence}
                      </span>
                      <span className="badge ai-real-badge">{activeReport.provider}</span>
                    </div>
                  </div>

                  <p>{content.incident_summary}</p>

                  <div className="ai-meta-grid">
                    <div className="metric-box">
                      <span className="metric-label">Provider</span>
                      <strong className="mono">{activeReport.provider}</strong>
                    </div>
                    <div className="metric-box">
                      <span className="metric-label">Model</span>
                      <strong className="mono">{activeReport.model}</strong>
                    </div>
                    <div className="metric-box">
                      <span className="metric-label">Token Usage</span>
                      <strong className="mono">
                        {activeReport.token_usage?.total_tokens !== null &&
                        activeReport.token_usage?.total_tokens !== undefined
                          ? `${activeReport.token_usage.total_tokens} total (${activeReport.token_usage.prompt_tokens ?? "?"} in / ${activeReport.token_usage.completion_tokens ?? "?"} out)`
                          : "Not reported"}
                      </strong>
                    </div>
                  </div>
                </section>

                <section className="card">
                  <h3>Threat Assessment</h3>
                  <p>{content.threat_assessment}</p>
                  <p className="muted-text">
                    <strong>Risk rationale:</strong> {content.risk_assessment.rationale}
                  </p>
                </section>

                <section className="card">
                  <h3>Attack Progression Narrative</h3>
                  <p>{content.attack_progression_narrative}</p>
                </section>

                <section className="card ai-observed-card">
                  <div className="ai-section-tag-row">
                    <h3>
                      <FileText size={16} className="inline-icon" aria-hidden="true" /> Observed
                      Facts
                    </h3>
                    <span className="badge ai-fact-badge">Observed Telemetry Fact</span>
                  </div>
                  {content.observed_facts.length === 0 ? (
                    <p className="muted-text">No observed facts listed in this report.</p>
                  ) : (
                    <ul className="ai-fact-list">
                      {content.observed_facts.map((fact) => (
                        <li key={fact.event_id} className="ai-fact-item">
                          <div className="ai-fact-top">
                            <span className="badge status-pill">{fact.protocol}</span>
                            <span className="mono muted-text">
                              {fact.honeypot_id} · {new Date(fact.timestamp_utc).toLocaleString()}
                            </span>
                            {availableEventIds.has(fact.event_id) && (
                              <button
                                type="button"
                                className="ai-ref-link mono"
                                onClick={() => onSelectEventInJourney(fact.event_id)}
                              >
                                View event {fact.event_id.slice(0, 8)}…
                              </button>
                            )}
                          </div>
                          <p>{fact.summary}</p>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>

                <section className="card ai-inference-card">
                  <div className="ai-section-tag-row">
                    <h3>
                      <ShieldAlert size={16} className="inline-icon" aria-hidden="true" />{" "}
                      Analytical Inferences
                    </h3>
                    <span className="badge ai-inference-badge">
                      AI-Generated Interpretation (Not Observed Fact)
                    </span>
                  </div>
                  {content.analytical_inferences.length === 0 ? (
                    <p className="muted-text">No analytical inferences listed.</p>
                  ) : (
                    <ul className="ai-inference-list">
                      {content.analytical_inferences.map((inf, idx) => (
                        <li key={idx} className="ai-inference-item">
                          <div className="ai-fact-top">
                            <span className={`badge tm-conf-${inf.confidence}`}>
                              Confidence: {inf.confidence}
                            </span>
                          </div>
                          <p>{inf.statement}</p>
                          {(inf.supporting_event_ids.length > 0 ||
                            inf.supporting_alert_ids.length > 0) && (
                            <div className="ai-ref-row">
                              {inf.supporting_event_ids.map((eid) =>
                                availableEventIds.has(eid) ? (
                                  <button
                                    key={eid}
                                    type="button"
                                    className="ai-ref-link mono"
                                    onClick={() => onSelectEventInJourney(eid)}
                                  >
                                    event:{eid.slice(0, 8)}
                                  </button>
                                ) : (
                                  <span key={eid} className="ai-ref-chip mono">
                                    event:{eid.slice(0, 8)}
                                  </span>
                                )
                              )}
                              {inf.supporting_alert_ids.map((aid) => (
                                <span
                                  key={aid}
                                  className="ai-ref-chip mono"
                                  title={alertsById.get(aid)?.title ?? aid}
                                >
                                  alert:{aid.slice(0, 8)}
                                </span>
                              ))}
                            </div>
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                </section>

                <section className="card">
                  <h3>Behavioral Correlation Explanation</h3>
                  <p>{content.behavioral_correlation_explanation}</p>
                </section>

                <section className="card">
                  <div className="ai-section-tag-row">
                    <h3>MITRE ATT&amp;CK Context</h3>
                    <span className="badge ai-inference-badge">Suspected Mappings Only</span>
                  </div>
                  {content.mitre_attack_context.length === 0 ? (
                    <p className="muted-text">
                      No suspected MITRE ATT&amp;CK mappings were included for this incident.
                    </p>
                  ) : (
                    <ul className="ai-fact-list">
                      {content.mitre_attack_context.map((m) => (
                        <li key={m.technique_id} className="ai-mitre-item">
                          <div className="ai-fact-top">
                            <strong className="mono">{m.technique_id}</strong>
                            <span>{m.technique_name}</span>
                            <span className="badge status-pill">
                              {m.tactic_id} · {m.tactic}
                            </span>
                            <span className="badge ai-suspected-badge">{m.mapping_status}</span>
                          </div>
                          <p>{m.rationale}</p>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>

                <section className="card">
                  <h3>Defensive Recommendations</h3>
                  {content.defensive_recommendations.length === 0 ? (
                    <p className="muted-text">No recommendations provided.</p>
                  ) : (
                    <ul className="ai-fact-list">
                      {content.defensive_recommendations.map((rec, idx) => (
                        <li key={idx} className="ai-rec-item">
                          <div className="ai-fact-top">
                            <span className={`badge severity-${rec.priority}`}>
                              {rec.priority}
                            </span>
                            <strong>{rec.action}</strong>
                          </div>
                          <p className="muted-text">{rec.rationale}</p>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>

                <section className="card">
                  <h3>
                    <CheckCircle2 size={16} className="inline-icon" aria-hidden="true" />{" "}
                    Investigation Conclusion
                  </h3>
                  <p>{content.investigation_conclusion}</p>
                </section>

                <section className="card">
                  <h3>Evidence References</h3>
                  <div className="ai-evidence-refs">
                    <div>
                      <span className="metric-label">
                        Referenced Event IDs ({activeReport.evidence_references.event_ids.length})
                      </span>
                      <div className="ai-ref-row">
                        {activeReport.evidence_references.event_ids.length === 0 ? (
                          <span className="muted-text">None</span>
                        ) : (
                          activeReport.evidence_references.event_ids.map((eid) =>
                            availableEventIds.has(eid) ? (
                              <button
                                key={eid}
                                type="button"
                                className="ai-ref-link mono"
                                onClick={() => onSelectEventInJourney(eid)}
                              >
                                {eid}
                              </button>
                            ) : (
                              <span key={eid} className="ai-ref-chip mono">
                                {eid}
                              </span>
                            )
                          )
                        )}
                      </div>
                    </div>
                    <div>
                      <span className="metric-label">
                        Referenced Alert IDs ({activeReport.evidence_references.alert_ids.length})
                      </span>
                      <div className="ai-ref-row">
                        {activeReport.evidence_references.alert_ids.length === 0 ? (
                          <span className="muted-text">None</span>
                        ) : (
                          activeReport.evidence_references.alert_ids.map((aid) => (
                            <span
                              key={aid}
                              className="ai-ref-chip mono"
                              title={alertsById.get(aid)?.title ?? aid}
                            >
                              {aid}
                              {alertsById.get(aid)?.rule_id
                                ? ` (${alertsById.get(aid)?.rule_id})`
                                : ""}
                            </span>
                          ))
                        )}
                      </div>
                    </div>
                  </div>
                </section>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
