import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Fingerprint,
  Info,
  RefreshCw,
  ShieldAlert,
} from "lucide-react";
import {
  getFingerprintMatches,
  listFingerprints,
  updateFingerprintLinkFeedback,
} from "../../api/fingerprints";
import type {
  BehavioralFingerprintResponse,
  FingerprintFeedback,
  FingerprintMatchResponse,
} from "../../types/fingerprint";
import { EmptyState, ErrorState, LoadingState } from "../StateFeedback";

const FEEDBACK_OPTIONS: ReadonlyArray<{ value: FingerprintFeedback; label: string }> = [
  { value: "confirmed_similar_activity", label: "Confirmed similar activity" },
  { value: "false_positive", label: "False positive" },
  { value: "dismissed", label: "Dismissed" },
  { value: "unreviewed", label: "Unreviewed" },
];

function formatFeedbackLabel(feedback: FingerprintFeedback | null): string {
  switch (feedback) {
    case "confirmed_similar_activity":
      return "Confirmed similar activity";
    case "false_positive":
      return "False positive";
    case "dismissed":
      return "Dismissed";
    case "unreviewed":
    default:
      return "Unreviewed";
  }
}

function isExpired(expiresAt: string | null): boolean {
  if (!expiresAt) {
    return false;
  }
  const ms = Date.parse(expiresAt);
  return Number.isFinite(ms) && ms <= Date.now();
}

function formatSimilarityPct(score: number): string {
  if (!Number.isFinite(score)) {
    return "0%";
  }
  return `${Math.round(Math.max(0, Math.min(1, score)) * 100)}%`;
}

export interface ThreatMemoryPanelProps {
  /** Optional incident scoping metadata (observed source IP and simulation ID). */
  sourceIp?: string;
  simulationId?: string | null;
  /** When true, explains that records are scope-matched rather than directly linked by incident_id. */
  isIncidentScoped?: boolean;
  /** Optional limit for fingerprints query. */
  limit?: number;
}

interface MatchState {
  loading: boolean;
  error: string | null;
  items: FingerprintMatchResponse[];
}

export function ThreatMemoryPanel({
  sourceIp,
  simulationId,
  isIncidentScoped = false,
  limit = 20,
}: ThreatMemoryPanelProps) {
  const [includeExpired, setIncludeExpired] = useState(false);
  const [fingerprints, setFingerprints] = useState<BehavioralFingerprintResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedFingerprintId, setSelectedFingerprintId] = useState<string | null>(null);
  const [matchesByFp, setMatchesByFp] = useState<Record<string, MatchState>>({});
  const [feedbackDrafts, setFeedbackDrafts] = useState<Record<string, FingerprintFeedback>>({});
  const [savingLinkId, setSavingLinkId] = useState<string | null>(null);
  const [feedbackErrors, setFeedbackErrors] = useState<Record<string, string>>({});
  const [feedbackSuccess, setFeedbackSuccess] = useState<Record<string, string>>({});
  const [expandedFeatures, setExpandedFeatures] = useState<Record<string, boolean>>({});

  // Lookup map to resolve compared_fingerprint_id metadata when present in the loaded set
  const fingerprintsById = useMemo(() => {
    const map = new Map<string, BehavioralFingerprintResponse>();
    for (const fp of fingerprints) {
      map.set(fp.fingerprint_id, fp);
    }
    return map;
  }, [fingerprints]);

  const loadFingerprints = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const items = await listFingerprints(
          {
            source_ip: sourceIp || undefined,
            simulation_id: simulationId ?? undefined,
            include_expired: includeExpired,
            limit,
          },
          signal
        );
        setFingerprints(items);
        setSelectedFingerprintId((prev) => {
          if (prev && items.some((fp) => fp.fingerprint_id === prev)) {
            return prev;
          }
          return items[0]?.fingerprint_id ?? null;
        });
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setError(err instanceof Error ? err.message : "Failed to load behavioral fingerprints.");
      } finally {
        setLoading(false);
      }
    },
    [sourceIp, simulationId, includeExpired, limit]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadFingerprints(controller.signal);
    return () => controller.abort();
  }, [loadFingerprints]);

  const loadMatches = useCallback(async (fingerprintId: string, signal?: AbortSignal) => {
    setMatchesByFp((prev) => ({
      ...prev,
      [fingerprintId]: {
        loading: true,
        error: null,
        items: prev[fingerprintId]?.items ?? [],
      },
    }));
    try {
      const items = await getFingerprintMatches(fingerprintId, { limit: 50 }, signal);
      setMatchesByFp((prev) => ({
        ...prev,
        [fingerprintId]: { loading: false, error: null, items },
      }));
      setFeedbackDrafts((prev) => {
        const next = { ...prev };
        for (const match of items) {
          if (!(match.link_id in next)) {
            next[match.link_id] = match.feedback ?? "unreviewed";
          }
        }
        return next;
      });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        return;
      }
      setMatchesByFp((prev) => ({
        ...prev,
        [fingerprintId]: {
          loading: false,
          error: err instanceof Error ? err.message : "Failed to load similarity matches.",
          items: [],
        },
      }));
    }
  }, []);

  useEffect(() => {
    if (!selectedFingerprintId) {
      return;
    }
    const controller = new AbortController();
    void loadMatches(selectedFingerprintId, controller.signal);
    return () => controller.abort();
  }, [selectedFingerprintId, loadMatches]);

  const handleSaveFeedback = async (fingerprintId: string, match: FingerprintMatchResponse) => {
    const chosen = feedbackDrafts[match.link_id] ?? match.feedback ?? "unreviewed";
    setSavingLinkId(match.link_id);
    setFeedbackErrors((prev) => {
      const next = { ...prev };
      delete next[match.link_id];
      return next;
    });
    setFeedbackSuccess((prev) => {
      const next = { ...prev };
      delete next[match.link_id];
      return next;
    });

    try {
      await updateFingerprintLinkFeedback(match.link_id, { feedback: chosen });
      // Refresh matches from backend so displayed feedback reflects persisted state
      // without overwriting comparison evidence locally.
      await loadMatches(fingerprintId);
      setFeedbackSuccess((prev) => ({
        ...prev,
        [match.link_id]: `Saved: ${formatFeedbackLabel(chosen)}`,
      }));
    } catch (err) {
      setFeedbackErrors((prev) => ({
        ...prev,
        [match.link_id]: err instanceof Error ? err.message : "Failed to update analyst feedback.",
      }));
    } finally {
      setSavingLinkId(null);
    }
  };

  const selectedFingerprint = selectedFingerprintId
    ? fingerprintsById.get(selectedFingerprintId) ?? null
    : null;
  const selectedMatchState: MatchState | undefined = selectedFingerprintId
    ? matchesByFp[selectedFingerprintId]
    : undefined;

  return (
    <section className="card threat-memory-panel" aria-label="Behavioral Threat Memory">
      <div className="panel-header">
        <div>
          <div className="panel-title-row">
            <h2>
              <Fingerprint size={18} className="inline-icon" aria-hidden="true" /> Behavioral Threat
              Memory
            </h2>
            <span className="origin-badge origin-suspected">
              Potentially Related Activity
            </span>
          </div>
          <p className="muted-text">
            Similarity matches compare sanitized activity-window behavior across sessions. High
            similarity never proves that two IP addresses belong to the same person or actor.
          </p>
        </div>

        <div className="threat-memory-controls">
          <label className="tm-toggle">
            <input
              type="checkbox"
              checked={includeExpired}
              onChange={(e) => setIncludeExpired(e.target.checked)}
            />
            <span>Include expired</span>
          </label>
          <button
            type="button"
            className="btn-secondary tm-refresh-btn"
            onClick={() => void loadFingerprints()}
            disabled={loading}
          >
            <RefreshCw size={14} aria-hidden="true" /> Refresh
          </button>
        </div>
      </div>

      {isIncidentScoped && (
        <div className="mitre-scope-note">
          <Info size={14} className="inline-icon" aria-hidden="true" />
          <span>
            <strong>API Scope Limitation:</strong> The current backend does not expose an explicit{" "}
            <code className="mono">incident_id → fingerprint_id</code> association. Fingerprints
            shown below are queried by observed <code className="mono">source_ip</code> (
            <code className="mono">{sourceIp}</code>)
            {simulationId ? (
              <>
                {" "}
                and <code className="mono">simulation_id</code> (
                <code className="mono">{simulationId}</code>)
              </>
            ) : (
              <> across all simulation scopes (this incident has no simulation ID)</>
            )}
            . They are not guaranteed to be exclusively bound to this incident.
          </span>
        </div>
      )}

      {loading ? (
        <LoadingState message="Loading behavioral fingerprints from Threat Memory..." />
      ) : error ? (
        <ErrorState message={error} onRetry={() => void loadFingerprints()} />
      ) : fingerprints.length === 0 ? (
        <EmptyState
          title="No behavioral fingerprints found"
          description={
            isIncidentScoped
              ? `No ${includeExpired ? "" : "active "}behavioral fingerprints matched source IP ${sourceIp}${simulationId ? ` and simulation ${simulationId}` : ""}.`
              : `No ${includeExpired ? "" : "active "}activity-window fingerprints are currently available in Threat Memory.`
          }
        />
      ) : (
        <div className="tm-layout">
          <div className="tm-fingerprint-list" role="list" aria-label="Behavioral fingerprints">
            {fingerprints.map((fp) => {
              const expired = isExpired(fp.expires_at);
              const isSelected = fp.fingerprint_id === selectedFingerprintId;
              const isFeatureOpen = Boolean(expandedFeatures[fp.fingerprint_id]);
              const summary = fp.feature_summary;

              return (
                <article
                  key={fp.fingerprint_id}
                  role="listitem"
                  className={`tm-fp-card${isSelected ? " selected" : ""}${expired ? " expired" : ""}`}
                >
                  <button
                    type="button"
                    className="tm-fp-select"
                    onClick={() => setSelectedFingerprintId(fp.fingerprint_id)}
                    aria-pressed={isSelected}
                  >
                    <div className="tm-fp-header">
                      <span className="mono tm-fp-id" title={fp.fingerprint_id}>
                        {fp.fingerprint_id}
                      </span>
                      {expired && (
                        <span className="origin-badge origin-unmapped">
                          <Clock size={11} aria-hidden="true" /> Expired
                        </span>
                      )}
                      {summary?.honeytoken_triggered && (
                        <span className="origin-badge origin-tripwire">Honeytoken</span>
                      )}
                    </div>

                    <dl className="tm-fp-meta">
                      <div>
                        <dt>Observed Source IP</dt>
                        <dd className="mono">{fp.source_ip}</dd>
                      </div>
                      <div>
                        <dt>Simulation ID</dt>
                        <dd className="mono">{fp.simulation_id ?? "None"}</dd>
                      </div>
                      <div>
                        <dt>Protocols</dt>
                        <dd>{fp.protocols.length > 0 ? fp.protocols.join(", ") : "None"}</dd>
                      </div>
                      <div>
                        <dt>Events</dt>
                        <dd>{fp.event_count}</dd>
                      </div>
                      <div>
                        <dt>First Seen</dt>
                        <dd className="mono">{new Date(fp.first_seen).toLocaleString()}</dd>
                      </div>
                      <div>
                        <dt>Last Seen</dt>
                        <dd className="mono">{new Date(fp.last_seen).toLocaleString()}</dd>
                      </div>
                      <div>
                        <dt>Expires At</dt>
                        <dd className="mono">
                          {fp.expires_at
                            ? new Date(fp.expires_at).toLocaleString()
                            : "No expiration"}
                        </dd>
                      </div>
                    </dl>
                  </button>

                  {summary && (
                    <div className="tm-feature-section">
                      <button
                        type="button"
                        className="mitre-expand-btn"
                        onClick={() =>
                          setExpandedFeatures((prev) => ({
                            ...prev,
                            [fp.fingerprint_id]: !prev[fp.fingerprint_id],
                          }))
                        }
                        aria-expanded={isFeatureOpen}
                      >
                        {isFeatureOpen ? (
                          <ChevronDown size={14} aria-hidden="true" />
                        ) : (
                          <ChevronRight size={14} aria-hidden="true" />
                        )}
                        <span>
                          Safe Feature Summary ({summary.dimensions_present.length} dimensions,{" "}
                          {summary.total_tokens} tokens)
                        </span>
                      </button>

                      {isFeatureOpen && (
                        <div className="tm-feature-body">
                          {summary.dimensions_present.length > 0 ? (
                            <div className="chip-list">
                              {summary.dimensions_present.map((dim) => (
                                <span key={dim} className="rule-chip mono">
                                  {dim} ({summary.token_counts[dim] ?? 0})
                                </span>
                              ))}
                            </div>
                          ) : (
                            <p className="muted-text">No behavioral dimensions extracted.</p>
                          )}

                          {Object.keys(summary.highlighted_patterns).length > 0 && (
                            <dl className="tm-highlighted-list">
                              {Object.entries(summary.highlighted_patterns).map(
                                ([dim, patterns]) => (
                                  <div key={dim}>
                                    <dt className="mono">{dim}</dt>
                                    <dd className="mono">
                                      {patterns.length > 0 ? patterns.join(", ") : "—"}
                                    </dd>
                                  </div>
                                )
                              )}
                            </dl>
                          )}

                          {summary.truncated && (
                            <p className="muted-text tm-small-note">
                              Feature summary patterns were truncated to preserve bounded API
                              responses.
                            </p>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </article>
              );
            })}
          </div>

          <div className="tm-matches-column" aria-label="Behavioral similarity matches">
            {!selectedFingerprint ? (
              <EmptyState
                title="Select a fingerprint"
                description="Choose a behavioral fingerprint on the left to inspect stored similarity comparisons."
              />
            ) : (
              <>
                <div className="tm-matches-header">
                  <div>
                    <h3>Potentially Related Activity Matches</h3>
                    <p className="mono muted-text">
                      Selected: {selectedFingerprint.fingerprint_id}
                    </p>
                  </div>
                  <button
                    type="button"
                    className="mitre-expand-btn"
                    onClick={() => void loadMatches(selectedFingerprint.fingerprint_id)}
                    disabled={selectedMatchState?.loading}
                  >
                    <RefreshCw size={12} aria-hidden="true" /> Reload matches
                  </button>
                </div>

                {selectedMatchState?.loading ? (
                  <LoadingState message="Loading stored similarity comparisons..." />
                ) : selectedMatchState?.error ? (
                  <ErrorState
                    message={selectedMatchState.error}
                    onRetry={() => void loadMatches(selectedFingerprint.fingerprint_id)}
                  />
                ) : !selectedMatchState || selectedMatchState.items.length === 0 ? (
                  <div className="mitre-empty-state">
                    <ShieldAlert size={20} className="muted-icon" aria-hidden="true" />
                    <div>
                      <strong>No potentially related matches stored</strong>
                      <p className="muted-text">
                        No historical fingerprints currently meet the similarity threshold against{" "}
                        <span className="mono">{selectedFingerprint.fingerprint_id}</span>.
                      </p>
                    </div>
                  </div>
                ) : (
                  <div className="tm-matches-list">
                    {selectedMatchState.items.map((match) => {
                      const comparedFp = fingerprintsById.get(match.compared_fingerprint_id);
                      const draftValue =
                        feedbackDrafts[match.link_id] ?? match.feedback ?? "unreviewed";
                      const isSaving = savingLinkId === match.link_id;
                      const matchPct = formatSimilarityPct(match.similarity_score);

                      return (
                        <article key={match.link_id} className="tm-match-card">
                          <div className="tm-match-top">
                            <div>
                              <span className="origin-badge origin-suspected">
                                Potentially Related
                              </span>
                              <div className="mono tm-compared-id">
                                Compared FP: {match.compared_fingerprint_id}
                              </div>
                              <div className="muted-text tm-small-note">
                                Observed Source IP:{" "}
                                {match.compared_fingerprint_source_ip ? (
                                  <span className="mono">
                                    {match.compared_fingerprint_source_ip}
                                  </span>
                                ) : comparedFp ? (
                                  <span className="mono">{comparedFp.source_ip}</span>
                                ) : (
                                  <span>Not available</span>
                                )}
                              </div>
                            </div>

                            <div className="tm-score-block">
                              <span className="tm-score-value">{matchPct}</span>
                              <span className={`badge tm-conf-${match.confidence}`}>
                                {match.confidence} confidence
                              </span>
                            </div>
                          </div>

                          <div
                            className="tm-score-bar-track"
                            role="progressbar"
                            aria-valuenow={Math.round(match.similarity_score * 100)}
                            aria-valuemin={0}
                            aria-valuemax={100}
                            aria-label="Behavioral similarity score"
                          >
                            <div
                              className="tm-score-bar-fill"
                              style={{ width: matchPct }}
                            />
                          </div>

                          <div className="tm-match-section">
                            <span className="meta-label">Matching Dimensions:</span>
                            {match.matching_dimensions.length > 0 ? (
                              <div className="chip-list">
                                {match.matching_dimensions.map((dim) => (
                                  <span key={dim} className="rule-chip mono">
                                    {dim}
                                  </span>
                                ))}
                              </div>
                            ) : (
                              <span className="muted-text tm-small-note">None listed</span>
                            )}
                          </div>

                          {match.match_reasons.length > 0 && (
                            <div className="tm-match-section">
                              <span className="meta-label">Match Reasons:</span>
                              <ul className="tm-bullet-list">
                                {match.match_reasons.map((reason, idx) => (
                                  <li key={idx}>{reason}</li>
                                ))}
                              </ul>
                            </div>
                          )}

                          {match.differences.length > 0 && (
                            <div className="tm-match-section">
                              <span className="meta-label">Differences:</span>
                              <ul className="tm-bullet-list">
                                {match.differences.map((diff, idx) => (
                                  <li key={idx}>{diff}</li>
                                ))}
                              </ul>
                            </div>
                          )}

                          <div className="alert-note-box">
                            <AlertTriangle size={13} className="inline-icon" aria-hidden="true" />{" "}
                            {match.disclaimer ||
                              "Behavioral similarity does not confirm that two sessions or IP addresses belong to the same actor."}
                          </div>

                          <div className="tm-feedback-box">
                            <div className="tm-feedback-row">
                              <span className="meta-label">
                                Current Feedback:{" "}
                                <strong>{formatFeedbackLabel(match.feedback)}</strong>
                              </span>
                            </div>
                            <div className="tm-feedback-controls">
                              <select
                                aria-label={`Analyst feedback for match ${match.link_id}`}
                                className="tm-feedback-select"
                                value={draftValue}
                                disabled={isSaving}
                                onChange={(e) =>
                                  setFeedbackDrafts((prev) => ({
                                    ...prev,
                                    [match.link_id]: e.target.value as FingerprintFeedback,
                                  }))
                                }
                              >
                                {FEEDBACK_OPTIONS.map((opt) => (
                                  <option key={opt.value} value={opt.value}>
                                    {opt.label}
                                  </option>
                                ))}
                              </select>
                              <button
                                type="button"
                                className="btn-secondary tm-save-btn"
                                disabled={isSaving}
                                onClick={() =>
                                  void handleSaveFeedback(
                                    selectedFingerprint.fingerprint_id,
                                    match
                                  )
                                }
                              >
                                {isSaving ? "Saving..." : "Save Feedback"}
                              </button>
                            </div>
                            {feedbackErrors[match.link_id] && (
                              <p className="tm-feedback-error" role="alert">
                                {feedbackErrors[match.link_id]}
                              </p>
                            )}
                            {feedbackSuccess[match.link_id] && (
                              <p className="tm-feedback-success">
                                <CheckCircle2
                                  size={13}
                                  className="inline-icon"
                                  aria-hidden="true"
                                />{" "}
                                {feedbackSuccess[match.link_id]}
                              </p>
                            )}
                          </div>
                        </article>
                      );
                    })}
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
