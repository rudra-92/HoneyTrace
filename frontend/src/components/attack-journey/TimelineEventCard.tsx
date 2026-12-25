import { AlertTriangle, Database, Globe, Radio, Terminal } from "lucide-react";
import type { EvidenceAlert, EvidenceProtocol, EvidenceTimelineEvent } from "../../types/evidence";

export interface ProtocolMeta {
  label: string;
  className: string;
}

export function getProtocolMeta(protocol: EvidenceProtocol): ProtocolMeta {
  switch (protocol) {
    case "http":
      return { label: "HTTP", className: "proto-http" };
    case "ssh":
      return { label: "SSH", className: "proto-ssh" };
    case "database":
      return { label: "Database", className: "proto-database" };
    default:
      return { label: "Unknown", className: "proto-unknown" };
  }
}

export function ProtocolIcon({ protocol, size = 16 }: { protocol: EvidenceProtocol; size?: number }) {
  switch (protocol) {
    case "http":
      return <Globe size={size} aria-hidden="true" />;
    case "ssh":
      return <Terminal size={size} aria-hidden="true" />;
    case "database":
      return <Database size={size} aria-hidden="true" />;
    default:
      return <Radio size={size} aria-hidden="true" />;
  }
}

function summarizeObservedDetails(event: EvidenceTimelineEvent): string | null {
  const d = event.observed_details;
  if (!d || typeof d !== "object") {
    return null;
  }
  if (event.protocol === "http") {
    const parts: string[] = [];
    if (typeof d.method === "string") parts.push(d.method);
    if (typeof d.path === "string") parts.push(d.path);
    if (typeof d.status_code === "number") parts.push(`HTTP ${d.status_code}`);
    return parts.length > 0 ? parts.join(" · ") : null;
  }
  if (event.protocol === "ssh") {
    const parts: string[] = [];
    if (typeof d.username === "string") parts.push(`user: ${d.username}`);
    if (typeof d.auth_outcome === "string") parts.push(`auth: ${d.auth_outcome}`);
    if (typeof d.command === "string") parts.push(`cmd: ${d.command}`);
    return parts.length > 0 ? parts.join(" · ") : null;
  }
  if (event.protocol === "database") {
    const parts: string[] = [];
    if (typeof d.database === "string") parts.push(`db: ${d.database}`);
    if (typeof d.auth_outcome === "string") parts.push(`auth: ${d.auth_outcome}`);
    if (typeof d.query === "string") parts.push(d.query);
    return parts.length > 0 ? parts.join(" · ") : null;
  }
  return null;
}

export interface TimelineEventCardProps {
  event: EvidenceTimelineEvent;
  linkedAlerts: EvidenceAlert[];
  selected: boolean;
  timeDeltaLabel: string | null;
  onSelect: (event: EvidenceTimelineEvent) => void;
}

export function TimelineEventCard({
  event,
  linkedAlerts,
  selected,
  timeDeltaLabel,
  onSelect,
}: TimelineEventCardProps) {
  const protoMeta = getProtocolMeta(event.protocol);
  const hasAlerts = event.linked_alert_ids.length > 0 || event.linked_rule_ids.length > 0;
  const detailSummary = summarizeObservedDetails(event);

  return (
    <li className="timeline-item">
      <div className={`timeline-rail ${protoMeta.className}`} aria-hidden="true">
        <span className={`timeline-node ${protoMeta.className} ${hasAlerts ? "has-alert" : ""}`}>
          <ProtocolIcon protocol={event.protocol} size={14} />
        </span>
      </div>

      <button
        type="button"
        onClick={() => onSelect(event)}
        aria-pressed={selected}
        className={`timeline-card ${selected ? "selected" : ""} ${hasAlerts ? "alert-linked" : "observed-only"}`}
      >
        <div className="timeline-card-top">
          <div className="timeline-badges">
            <span className={`proto-badge ${protoMeta.className}`}>
              <ProtocolIcon protocol={event.protocol} size={13} />
              {protoMeta.label}
            </span>
            <span className="honeypot-tag">{event.honeypot_id}</span>
            <span className={`badge severity-${event.sensor_severity}`}>{event.sensor_severity}</span>
            {hasAlerts ? (
              <span className="origin-badge alert-origin">
                <AlertTriangle size={12} aria-hidden="true" />
                Alert Triggered
              </span>
            ) : (
              <span className="origin-badge observed-origin">Observed Event</span>
            )}
          </div>
          <div className="timeline-time-group">
            {timeDeltaLabel && <span className="delta-pill">{timeDeltaLabel}</span>}
            <time className="mono muted-text" dateTime={event.timestamp_utc}>
              {new Date(event.timestamp_utc).toLocaleString()}
            </time>
          </div>
        </div>

        <div className="timeline-card-title">
          <strong className="mono">{event.event_type}</strong>
          {event.session_id && (
            <span className="session-chip mono">session: {event.session_id}</span>
          )}
        </div>

        {detailSummary && <p className="timeline-summary mono">{detailSummary}</p>}

        {(hasAlerts || event.threat_indicators.length > 0) && (
          <div className="timeline-card-footer">
            {linkedAlerts.map((alert) => (
              <span key={alert.alert_id} className="linked-alert-chip">
                {alert.rule_id}: {alert.title}
              </span>
            ))}
            {linkedAlerts.length === 0 &&
              event.linked_rule_ids.map((ruleId) => (
                <span key={ruleId} className="linked-alert-chip">
                  Rule {ruleId}
                </span>
              ))}
            {event.threat_indicators.map((ind) => (
              <span key={ind} className="indicator-chip mono">
                {ind}
              </span>
            ))}
          </div>
        )}
      </button>
    </li>
  );
}
