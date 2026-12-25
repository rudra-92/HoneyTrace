import { FormEvent, useCallback, useEffect, useState } from "react";
import { AlertTriangle, KeyRound, Plus, RefreshCw, ShieldOff, X } from "lucide-react";
import {
  createHoneytoken,
  getHoneytokenInteractions,
  listHoneytokens,
  revokeHoneytoken,
} from "../api/honeytokens";
import { EmptyState, ErrorState, LoadingState } from "../components/StateFeedback";
import type {
  HoneytokenCreatedResponse,
  HoneytokenInteractionResponse,
  HoneytokenResponse,
  HoneytokenSeverity,
  HoneytokenStatus,
} from "../types/honeytoken";

export function HoneytokensPage() {
  const [tokens, setTokens] = useState<HoneytokenResponse[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<HoneytokenStatus | "">("");

  const [label, setLabel] = useState("");
  const [tokenType, setTokenType] = useState("api_key");
  const [placement, setPlacement] = useState("simulated_db_query");
  const [severity, setSeverity] = useState<HoneytokenSeverity>("critical");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  // Held strictly in React memory only — never persisted to storage or logged.
  const [createdOnce, setCreatedOnce] = useState<HoneytokenCreatedResponse | null>(null);

  const [selected, setSelected] = useState<HoneytokenResponse | null>(null);
  const [interactions, setInteractions] = useState<HoneytokenInteractionResponse[]>([]);
  const [intLoading, setIntLoading] = useState(false);
  const [intError, setIntError] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [revokeError, setRevokeError] = useState<string | null>(null);

  const loadTokens = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const items = await listHoneytokens(
          { status: statusFilter || undefined, limit: 50 },
          signal
        );
        setTokens(items);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setError(err instanceof Error ? err.message : "Failed to load honeytokens.");
      } finally {
        setLoading(false);
      }
    },
    [statusFilter]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadTokens(controller.signal);
    return () => controller.abort();
  }, [loadTokens]);

  // Clear one-time plaintext token if the analyst leaves this page.
  useEffect(() => {
    return () => {
      setCreatedOnce(null);
    };
  }, []);

  useEffect(() => {
    if (!selected) {
      setInteractions([]);
      setIntError(null);
      return;
    }
    const controller = new AbortController();
    setIntLoading(true);
    setIntError(null);
    getHoneytokenInteractions(selected.honeytoken_id, { limit: 50 }, controller.signal)
      .then((items) => setInteractions(items))
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        setIntError(err instanceof Error ? err.message : "Failed to load interaction history.");
      })
      .finally(() => setIntLoading(false));
    return () => controller.abort();
  }, [selected]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!label.trim()) {
      setCreateError("Label is required.");
      return;
    }
    setCreating(true);
    setCreateError(null);
    try {
      const created = await createHoneytoken({
        label: label.trim(),
        token_type: tokenType.trim() || "api_key",
        placement: placement.trim() || "simulated_db_query",
        severity,
      });
      setCreatedOnce(created);
      setLabel("");
      await loadTokens();
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : "Failed to create honeytoken.");
    } finally {
      setCreating(false);
    }
  };

  const handleRevoke = async (honeytokenId: string) => {
    setRevokingId(honeytokenId);
    setRevokeError(null);
    try {
      const updated = await revokeHoneytoken(honeytokenId);
      setConfirmRevokeId(null);
      if (selected?.honeytoken_id === honeytokenId) {
        setSelected(updated);
      }
      await loadTokens();
    } catch (err) {
      setRevokeError(err instanceof Error ? err.message : "Failed to revoke honeytoken.");
    } finally {
      setRevokingId(null);
    }
  };

  return (
    <div className="page-stack">
      <section className="card">
        <div className="card-header">
          <div>
            <h2>Honeytoken Management</h2>
            <p className="muted-text">
              Generate synthetic decoy credentials, monitor HTK001 trigger history, and revoke
              tokens safely. Plaintext tokens are hashed server-side and never persisted.
            </p>
          </div>
          <button
            type="button"
            className="btn-secondary sensor-refresh-btn"
            onClick={() => void loadTokens()}
            disabled={loading}
          >
            <RefreshCw size={14} aria-hidden="true" /> Refresh
          </button>
        </div>

        <form className="filter-bar" onSubmit={(e) => void handleCreate(e)}>
          <input
            type="text"
            className="filter-input"
            placeholder="Token label (e.g. demo-db-canary)"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            aria-label="Honeytoken label"
          />
          <input
            type="text"
            className="filter-input"
            placeholder="Token type"
            value={tokenType}
            onChange={(e) => setTokenType(e.target.value)}
            aria-label="Honeytoken type"
          />
          <input
            type="text"
            className="filter-input"
            placeholder="Placement"
            value={placement}
            onChange={(e) => setPlacement(e.target.value)}
            aria-label="Honeytoken placement"
          />
          <select
            className="filter-select"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as HoneytokenSeverity)}
            aria-label="Honeytoken severity"
          >
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
          <button type="submit" className="btn-secondary sensor-refresh-btn" disabled={creating}>
            <Plus size={14} aria-hidden="true" />
            {creating ? "Generating..." : "Create Honeytoken"}
          </button>
        </form>
        {createError && (
          <p className="tm-feedback-error" role="alert">
            {createError}
          </p>
        )}
      </section>

      {createdOnce && (
        <div className="notice-banner warning-banner" role="alert">
          <AlertTriangle size={18} aria-hidden="true" />
          <div>
            <strong>Copy Your Synthetic Honeytoken Now — Shown Once Only</strong>
            <p>
              For security, the plaintext token below is held in memory only and{" "}
              <strong>cannot be retrieved again</strong> after dismissing this notice.
            </p>
            <div className="htk-once-box mono">{createdOnce.token}</div>
            <button
              type="button"
              className="mitre-expand-btn"
              onClick={() => setCreatedOnce(null)}
            >
              I have saved it — Dismiss
            </button>
          </div>
        </div>
      )}

      <div className="filter-bar">
        <select
          className="filter-select"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as HoneytokenStatus | "")}
          aria-label="Filter honeytokens by status"
        >
          <option value="">All Statuses</option>
          <option value="active">Active</option>
          <option value="triggered">Triggered</option>
          <option value="revoked">Revoked</option>
        </select>
      </div>

      {revokeError && (
        <p className="tm-feedback-error" role="alert">
          {revokeError}
        </p>
      )}

      {loading ? (
        <LoadingState message="Loading honeytokens..." />
      ) : error ? (
        <ErrorState message={error} onRetry={() => void loadTokens()} />
      ) : !tokens || tokens.length === 0 ? (
        <EmptyState
          title="No honeytokens registered"
          description="Create a synthetic honeytoken above to begin deception tripwire monitoring."
        />
      ) : (
        <div className={selected ? "soc-split-grid" : ""}>
          <section className="card table-card">
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Label</th>
                    <th>Hint</th>
                    <th>Type</th>
                    <th>Status</th>
                    <th>Severity</th>
                    <th>Triggers</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {tokens.map((tok) => (
                    <tr
                      key={tok.honeytoken_id}
                      className={selected?.honeytoken_id === tok.honeytoken_id ? "row-selected" : ""}
                    >
                      <td>
                        <KeyRound size={13} className="inline-icon" aria-hidden="true" />{" "}
                        {tok.label}
                      </td>
                      <td className="mono">{tok.token_hint}</td>
                      <td className="mono">{tok.token_type}</td>
                      <td>
                        <span
                          className={`badge ${
                            tok.status === "triggered"
                              ? "severity-critical"
                              : tok.status === "active"
                              ? "sensor-status-online"
                              : "status-pill"
                          }`}
                        >
                          {tok.status}
                        </span>
                      </td>
                      <td>
                        <span className={`badge severity-${tok.severity}`}>{tok.severity}</span>
                      </td>
                      <td>{tok.trigger_count}</td>
                      <td>
                        <div className="filter-actions">
                          <button
                            type="button"
                            className="mitre-expand-btn"
                            onClick={() => setSelected(tok)}
                          >
                            Details
                          </button>
                          {tok.status !== "revoked" &&
                            (confirmRevokeId === tok.honeytoken_id ? (
                              <>
                                <button
                                  type="button"
                                  className="btn-danger"
                                  disabled={revokingId === tok.honeytoken_id}
                                  onClick={() => void handleRevoke(tok.honeytoken_id)}
                                >
                                  {revokingId === tok.honeytoken_id ? "Revoking..." : "Confirm"}
                                </button>
                                <button
                                  type="button"
                                  className="mitre-expand-btn"
                                  onClick={() => setConfirmRevokeId(null)}
                                >
                                  Cancel
                                </button>
                              </>
                            ) : (
                              <button
                                type="button"
                                className="mitre-expand-btn"
                                onClick={() => setConfirmRevokeId(tok.honeytoken_id)}
                              >
                                <ShieldOff size={12} aria-hidden="true" /> Revoke
                              </button>
                            ))}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {selected && (
            <aside className="card detail-panel" aria-label="Honeytoken details">
              <div className="detail-panel-header">
                <div>
                  <h2>{selected.label}</h2>
                  <p className="mono muted-text">{selected.honeytoken_id}</p>
                </div>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="Close honeytoken details"
                  onClick={() => setSelected(null)}
                >
                  <X size={16} aria-hidden="true" />
                </button>
              </div>
              <dl className="detail-kv-grid">
                <div>
                  <dt>Token Hint</dt>
                  <dd className="mono">{selected.token_hint}</dd>
                </div>
                <div>
                  <dt>Placement</dt>
                  <dd>{selected.placement}</dd>
                </div>
                <div>
                  <dt>Status</dt>
                  <dd>{selected.status}</dd>
                </div>
                <div>
                  <dt>Trigger Count</dt>
                  <dd>{selected.trigger_count}</dd>
                </div>
                <div>
                  <dt>Last Triggered</dt>
                  <dd className="mono">
                    {selected.last_triggered_at
                      ? new Date(selected.last_triggered_at).toLocaleString()
                      : "Never"}
                  </dd>
                </div>
              </dl>

              <div className="detail-section">
                <h3>Interaction History ({interactions.length})</h3>
                {intLoading ? (
                  <LoadingState message="Loading interaction history..." />
                ) : intError ? (
                  <ErrorState message={intError} />
                ) : interactions.length === 0 ? (
                  <p className="muted-text">No trigger interactions recorded for this token.</p>
                ) : (
                  <ul className="linked-alerts-list">
                    {interactions.map((item) => (
                      <li key={`${item.event_id}-${item.alert_id}`} className="linked-alert-item">
                        <div className="linked-alert-row">
                          <strong className="mono">{item.event_type}</strong>
                          <span className={`badge severity-${item.severity}`}>
                            {item.severity}
                          </span>
                        </div>
                        <div className="muted-text">
                          {item.honeypot_id} · <span className="mono">{item.source_ip}</span>
                        </div>
                        <div className="mono muted-text">
                          {new Date(item.timestamp_utc).toLocaleString()}
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </aside>
          )}
        </div>
      )}
    </div>
  );
}
