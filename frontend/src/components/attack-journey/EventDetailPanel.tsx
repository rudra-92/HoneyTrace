import { AlertTriangle, ExternalLink, Info, ShieldCheck } from "lucide-react";
import type {
  EvidenceAlert,
  EvidenceProtocol,
  EvidenceTimelineEvent,
} from "../../types/evidence";
import type { MitreClassification } from "../../types/incident";
import { getProtocolMeta, ProtocolIcon } from "./TimelineEventCard";

function getClassificationMeta(classification: MitreClassification | null): {
  label: string;
  className: string;
} {
  switch (classification) {
    case "attack_behavior":
      return { label: "Suspected ATT&CK Mapping", className: "origin-suspected" };
    case "deception_tripwire":
      return { label: "Deception Tripwire", className: "origin-tripwire" };
    case "unmapped_insufficient_evidence":
      return { label: "Unmapped (Insufficient Evidence)", className: "origin-unmapped" };
    default:
      return { label: "Unmapped", className: "origin-unmapped" };
  }
}

const ALLOWLISTED_KEYS_BY_PROTOCOL: Record<EvidenceProtocol, readonly string[]> = {
  http: ["method", "path", "status_code", "query_param_names", "user_agent"],
  ssh: ["username", "auth_outcome", "command"],
  database: ["database", "username", "auth_outcome", "query", "executed"],
  unknown: [],
};

const DETAIL_LABELS: Record<string, string> = {
  method: "HTTP Method",
  path: "Normalized Path",
  status_code: "Status Code",
  query_param_names: "Query Param Names",
  user_agent: "User-Agent",
  username: "Username",
  auth_outcome: "Auth Outcome",
  command: "Attempted Command",
  database: "Database",
  query: "Simulated Query",
  executed: "Executed",
};

function formatObservedValue(value: unknown): string {
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    return String(value);
  }
  if (typeof value === "string") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.filter((item) => typeof item === "string" || typeof item === "number").join(", ");
  }
  return "";
}

export interface EventDetailPanelProps {
  event: EvidenceTimelineEvent | null;
  alertsById: Map<string, EvidenceAlert>;
  onSelectEventId?: (eventId: string) => void;
}

export function EventDetailPanel({
  event,
  alertsById,
  onSelectEventId,
}: EventDetailPanelProps) {
  if (!event) {
    return (
      <aside className="card detail-panel" aria-label="Selected event details">
        <h2>Event Inspector</h2>
        <p className="muted-text">
          Select an event from the Attack Journey timeline to inspect its sanitized telemetry,
          session metadata, and linked detection alerts.
        </p>
      </aside>
    );
  }

  const protoMeta = getProtocolMeta(event.protocol);
  const linkedAlerts = event.linked_alert_ids
    .map((id) => alertsById.get(id))
    .filter((item): item is EvidenceAlert => item !== undefined);

  const allowlistedKeys = ALLOWLISTED_KEYS_BY_PROTOCOL[event.protocol];
  const safeDetailEntries = allowlistedKeys
    .map((key) => {
      const raw = event.observed_details?.[key];
      if (raw === undefined || raw === null) {
        return null;
      }
      const formatted = formatObservedValue(raw);
      if (!formatted) {
        return null;
      }
      return { key, label: DETAIL_LABELS[key] ?? key, value: formatted };
    })
    .filter((entry): entry is { key: string; label: string; value: string } => entry !== null);

  return (
    <aside className="card detail-panel" aria-label="Selected event details">
      <div className="detail-panel-header">
        <div>
          <div className="panel-title-row">
            <h2>Event Inspector</h2>
            <span className="origin-badge origin-observed">Observed</span>
          </div>
          <p className="mono muted-text">ID: {event.event_id}</p>
        </div>
        <span className={`proto-badge ${protoMeta.className}`}>
          <ProtocolIcon protocol={event.protocol} size={14} />
          {protoMeta.label}
        </span>
      </div>

      <dl className="detail-kv-grid">
        <div>
          <dt>Timestamp (UTC)</dt>
          <dd className="mono">{new Date(event.timestamp_utc).toISOString()}</dd>
        </div>
        <div>
          <dt>Local Time</dt>
          <dd className="mono">{new Date(event.timestamp_utc).toLocaleString()}</dd>
        </div>
        <div>
          <dt>Honeypot Sensor</dt>
          <dd>{event.honeypot_id}</dd>
        </div>
        <div>
          <dt>Event Type</dt>
          <dd className="mono">{event.event_type}</dd>
        </div>
        <div>
          <dt>Observed Source IP</dt>
          <dd className="mono">{event.source_ip}</dd>
        </div>
        <div>
          <dt>Session ID</dt>
          <dd className="mono">{event.session_id ?? "Not reported"}</dd>
        </div>
        <div>
          <dt>Sensor Severity</dt>
          <dd>
            <span className={`badge severity-${event.sensor_severity}`}>{event.sensor_severity}</span>
          </dd>
        </div>
      </dl>

      <div className="detail-section">
        <div className="section-heading-row">
          <h3>Sanitized Observed Details</h3>
          <span className="origin-badge origin-observed">Observed Telemetry</span>
        </div>
        {safeDetailEntries.length === 0 ? (
          <p className="muted-text">No additional allowlisted protocol details recorded.</p>
        ) : (
          <dl className="detail-observed-list">
            {safeDetailEntries.map((entry) => (
              <div key={entry.key}>
                <dt>{entry.label}</dt>
                <dd className="mono detail-code-val">{entry.value}</dd>
              </div>
            ))}
          </dl>
        )}
      </div>

      <div className="detail-section">
        <h3>Threat Indicators ({event.threat_indicators.length})</h3>
        {event.threat_indicators.length === 0 ? (
          <p className="muted-text">None recorded.</p>
        ) : (
          <div className="chip-list">
            {event.threat_indicators.map((ind) => (
              <span key={ind} className="indicator-chip mono">
                {ind}
              </span>
            ))}
          </div>
        )}
      </div>

      <div className="detail-section">
        <div className="section-heading-row">
          <h3>Linked Detection Alerts ({event.linked_alert_ids.length})</h3>
          {event.linked_alert_ids.length > 0 && (
            <span className="origin-badge origin-suspected">Rule Assessment</span>
          )}
        </div>
        {event.linked_alert_ids.length === 0 ? (
          <p className="muted-text">
            <ShieldCheck size={14} className="inline-icon" aria-hidden="true" /> No detection rules
            linked directly to this event.
          </p>
        ) : linkedAlerts.length > 0 ? (
          <ul className="linked-alerts-list">
            {linkedAlerts.map((alert) => {
              const classificationMeta = getClassificationMeta(alert.mitre_classification);
              return (
                <li key={alert.alert_id} className="linked-alert-item">
                  <div className="linked-alert-row">
                    <strong>
                      <AlertTriangle size={13} className="inline-icon" aria-hidden="true" />{" "}
                      {alert.rule_id} — {alert.title}
                    </strong>
                    <span className={`badge severity-${alert.severity}`}>{alert.severity}</span>
                  </div>

                  <div className="linked-alert-classification">
                    <span className={`origin-badge ${classificationMeta.className}`}>
                      {classificationMeta.label}
                    </span>
                    <span className="mono muted-text">Alert: {alert.alert_id}</span>
                  </div>

                  <p className="muted-text">{alert.description}</p>

                  {alert.mitre_mappings.length > 0 && (
                    <div className="alert-mitre-list">
                      {alert.mitre_mappings.map((mapping) => (
                        <div key={mapping.technique_id} className="alert-mitre-item">
                          <div className="alert-mitre-top">
                            <div>
                              <span className="mono mitre-technique-id">
                                {mapping.technique_id}
                              </span>{" "}
                              <strong>{mapping.technique_name}</strong>
                            </div>
                            <span className="origin-badge origin-suspected">
                              {mapping.mapping_status}
                            </span>
                          </div>
                          <div className="alert-mitre-tactic muted-text">
                            Tactic: {mapping.tactic} (
                            <span className="mono">{mapping.tactic_id}</span>)
                            {mapping.reference_url && (
                              <>
                                {" "}
                                ·{" "}
                                <a
                                  href={mapping.reference_url}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="mitre-ref-link"
                                >
                                  ATT&amp;CK <ExternalLink size={11} aria-hidden="true" />
                                </a>
                              </>
                            )}
                          </div>
                          <details className="mitre-mapping-details">
                            <summary>Rationale &amp; analytical caveats</summary>
                            <div className="mitre-details-body">
                              <p>
                                <strong>Rationale:</strong> {mapping.rationale}
                              </p>
                              <p>
                                <strong>Caveat:</strong> {mapping.caveat}
                              </p>
                            </div>
                          </details>
                        </div>
                      ))}
                    </div>
                  )}

                  {alert.unmapped_reason && (
                    <div className="alert-note-box">
                      <strong>Unmapped Reason:</strong> {alert.unmapped_reason}
                    </div>
                  )}

                  {alert.analytical_note && (
                    <div className="alert-note-box">
                      <Info size={13} className="inline-icon" aria-hidden="true" />{" "}
                      <strong>Analytical Note:</strong> {alert.analytical_note}
                    </div>
                  )}

                  {alert.supporting_event_ids.length > 0 && (
                    <details className="supporting-events-details">
                      <summary>
                        Supporting Events ({alert.supporting_event_ids.length})
                      </summary>
                      <div className="supporting-events-chips">
                        {alert.supporting_event_ids.map((eid) => {
                          const isCurrent = eid === event.event_id;
                          return onSelectEventId && !isCurrent ? (
                            <button
                              key={eid}
                              type="button"
                              className="supporting-event-btn mono"
                              onClick={() => onSelectEventId(eid)}
                              title={`Inspect event ${eid}`}
                            >
                              {eid}
                            </button>
                          ) : (
                            <span
                              key={eid}
                              className={`supporting-event-chip mono${isCurrent ? " current" : ""}`}
                            >
                              {eid}
                              {isCurrent ? " (current)" : ""}
                            </span>
                          );
                        })}
                      </div>
                    </details>
                  )}
                </li>
              );
            })}
          </ul>
        ) : (
          <ul className="linked-alerts-list">
            {event.linked_alert_ids.map((aid) => (
              <li key={aid} className="linked-alert-item mono">
                {aid}
              </li>
            ))}
          </ul>
        )}
      </div>
    </aside>
  );
}
