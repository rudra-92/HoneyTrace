import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  RefreshCw,
  Settings2,
  Zap,
} from "lucide-react";
import {
  listAIProviders,
  setDefaultAIProvider,
  testAIProviderConnection,
} from "../api/aiProviders";
import { ApiClientError } from "../api/client";
import type {
  AIProviderId,
  AIProviderStatusResponse,
  AIProviderTestResponse,
} from "../types/aiProvider";
import { ErrorState, LoadingState } from "../components/StateFeedback";

interface ProviderTestState {
  testing: boolean;
  result?: AIProviderTestResponse;
  error?: string;
}

export function AIProviderSettingsPage() {
  const [providers, setProviders] = useState<AIProviderStatusResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [selectedModels, setSelectedModels] = useState<Record<string, string>>({});
  const [testStates, setTestStates] = useState<Record<string, ProviderTestState>>({});
  const [savingDefaultFor, setSavingDefaultFor] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ type: "ok" | "error"; text: string } | null>(null);

  const loadProviders = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setLoadError(null);
    try {
      const items = await listAIProviders(signal);
      setProviders(items);
      setSelectedModels((prev) => {
        const next: Record<string, string> = { ...prev };
        for (const p of items) {
          if (!next[p.provider_id]) {
            next[p.provider_id] = p.selected_model || p.default_model;
          }
        }
        return next;
      });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setLoadError(
        err instanceof ApiClientError ? err.detail : "Failed to load AI provider settings."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadProviders(controller.signal);
    return () => controller.abort();
  }, [loadProviders]);

  const handleTest = useCallback(
    async (providerId: AIProviderId) => {
      const model = selectedModels[providerId];
      setTestStates((prev) => ({
        ...prev,
        [providerId]: { testing: true },
      }));
      setNotice(null);
      try {
        const res = await testAIProviderConnection(providerId, model);
        setTestStates((prev) => ({
          ...prev,
          [providerId]: { testing: false, result: res },
        }));
      } catch (err) {
        const msg =
          err instanceof ApiClientError
            ? err.status === 429 && err.retryAfter
              ? `${err.detail} (Retry-After: ${err.retryAfter}s)`
              : err.detail
            : "Connection test failed.";
        setTestStates((prev) => ({
          ...prev,
          [providerId]: { testing: false, error: msg },
        }));
      }
    },
    [selectedModels]
  );

  const handleSetDefault = useCallback(
    async (providerId: AIProviderId) => {
      const model = selectedModels[providerId];
      setSavingDefaultFor(providerId);
      setNotice(null);
      try {
        const saved = await setDefaultAIProvider(providerId, model);
        setNotice({
          type: "ok",
          text: `Saved default provider '${saved.provider_id}' (${saved.model}). No API keys were stored and .env was not modified.`,
        });
        await loadProviders();
      } catch (err) {
        setNotice({
          type: "error",
          text:
            err instanceof ApiClientError
              ? err.detail
              : "Failed to persist default AI provider preference.",
        });
      } finally {
        setSavingDefaultFor(null);
      }
    },
    [selectedModels, loadProviders]
  );

  return (
    <div className="page-stack">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">AI Provider Settings</h1>
          <p className="muted-text">
            Manage real AI providers for HoneyTrace investigations. API keys remain strictly in
            backend environment configuration and are never displayed or stored in the browser.
          </p>
        </div>
        <button
          type="button"
          className="btn-secondary"
          onClick={() => void loadProviders()}
          disabled={loading}
        >
          <RefreshCw size={14} aria-hidden="true" />
          Refresh Status
        </button>
      </div>

      {notice && (
        <div
          className={`notice-banner ${notice.type === "error" ? "warning-banner" : ""}`}
          role={notice.type === "error" ? "alert" : "status"}
        >
          {notice.type === "ok" ? (
            <CheckCircle2 size={16} aria-hidden="true" />
          ) : (
            <AlertTriangle size={16} aria-hidden="true" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

      {loading ? (
        <LoadingState message="Loading AI provider configuration status..." />
      ) : loadError ? (
        <ErrorState message={loadError} onRetry={() => void loadProviders()} />
      ) : (
        <div className="provider-cards-grid">
          {providers.map((provider) => {
            const currentModel = selectedModels[provider.provider_id] || provider.default_model;
            const testState = testStates[provider.provider_id];
            const isSaving = savingDefaultFor === provider.provider_id;
            return (
              <article
                key={provider.provider_id}
                className={`card provider-card ${provider.is_default_provider ? "is-default" : ""}`}
              >
                <div className="provider-card-header">
                  <div>
                    <h2 className="provider-card-title">
                      <Settings2 size={15} aria-hidden="true" />
                      {provider.display_name}
                    </h2>
                    <code className="mono muted-text">{provider.provider_id}</code>
                  </div>
                  <div className="provider-badges">
                    {provider.is_default_provider && (
                      <span className="badge status-pill">DEFAULT</span>
                    )}
                    <span className="badge status-pill">
                      {provider.api_key_configured ? "CONFIGURED" : "NOT CONFIGURED"}
                    </span>
                  </div>
                </div>

                <div className="provider-meta">
                  <div>
                    <span className="muted-text">Env Variable: </span>
                    <code className="mono">{provider.api_key_env}</code>
                  </div>
                  <div>
                    <span className="muted-text">Endpoint: </span>
                    <code className="mono">{provider.base_url}</code>
                  </div>
                  <div>
                    <span className="muted-text">Availability: </span>
                    <span className="mono">{provider.availability}</span>
                  </div>
                </div>

                <label className="provider-model-label">
                  <span className="muted-text">Model</span>
                  <select
                    className="form-select mono"
                    value={currentModel}
                    onChange={(e) =>
                      setSelectedModels((prev) => ({
                        ...prev,
                        [provider.provider_id]: e.target.value,
                      }))
                    }
                  >
                    {provider.models.map((m) => (
                      <option key={m.model_id} value={m.model_id}>
                        {m.display_name} ({m.model_id})
                      </option>
                    ))}
                  </select>
                </label>

                {testState?.result && (
                  <div className="provider-test-output mono" role="status">
                    <CheckCircle2 size={14} aria-hidden="true" />
                    <span>
                      OK ({Math.round(testState.result.latency_ms ?? 0)}ms) · requested=
                      {testState.result.requested_model} · returned=
                      {testState.result.returned_model}
                    </span>
                  </div>
                )}

                {testState?.error && (
                  <div className="provider-test-output error mono" role="alert">
                    <AlertTriangle size={14} aria-hidden="true" />
                    <span>{testState.error}</span>
                  </div>
                )}

                <div className="provider-card-actions">
                  <button
                    type="button"
                    className="btn-secondary"
                    disabled={testState?.testing || !provider.api_key_configured}
                    onClick={() => void handleTest(provider.provider_id)}
                  >
                    {testState?.testing ? (
                      <>
                        <Loader2 size={14} className="ai-spin" aria-hidden="true" />
                        Testing…
                      </>
                    ) : (
                      <>
                        <Zap size={14} aria-hidden="true" />
                        Connection Test
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    className="btn-primary"
                    disabled={isSaving}
                    onClick={() => void handleSetDefault(provider.provider_id)}
                  >
                    {isSaving ? "Saving…" : provider.is_default_provider ? "Update Default Model" : "Set as Default"}
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
