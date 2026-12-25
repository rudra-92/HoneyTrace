import type {
  AlertSeverity,
  AlertStatus,
  IncidentSeverity,
  IncidentStatus,
  MitreClassification,
  MitreMappingResponse,
} from "./incident";

export type EvidenceProtocol = "http" | "ssh" | "database" | "unknown";
export type EventSeverity = "low" | "medium" | "high" | "critical";

export interface EvidenceIncidentSummary {
  incident_id: string;
  title: string;
  description: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  source_ip: string;
  simulation_id: string | null;
  honeypot_ids: string[];
  alert_count: number;
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
}

export interface EvidenceAlert {
  alert_id: string;
  rule_id: string;
  title: string;
  description: string;
  honeypot_id: string;
  source_ip: string | null;
  severity: AlertSeverity;
  status: AlertStatus;
  event_count: number;
  first_seen: string;
  last_seen: string;
  supporting_event_ids: string[];
  mitre_mappings: MitreMappingResponse[];
  mitre_classification: MitreClassification | null;
  unmapped_reason: string | null;
  analytical_note: string | null;
}

export interface EvidenceMitreSummaryEntry {
  technique_id: string;
  technique_name: string;
  tactic_id: string;
  tactic: string;
  mapping_status: "suspected";
  reference_url: string | null;
  supporting_alert_ids: string[];
  supporting_rule_ids: string[];
}

export interface EvidenceTimelineEvent {
  event_id: string;
  timestamp_utc: string;
  honeypot_id: string;
  protocol: EvidenceProtocol;
  event_type: string;
  source_ip: string;
  session_id: string | null;
  sensor_severity: EventSeverity;
  threat_indicators: string[];
  linked_alert_ids: string[];
  linked_rule_ids: string[];
  observed_details: Record<string, unknown>;
}

export interface EvidenceMetadata {
  schema_version: string;
  collected_at: string;
  total_alerts: number;
  included_alerts: number;
  total_events: number;
  included_events: number;
  honeypot_count: number;
  included_honeypot_count: number;
  truncated: boolean;
  alerts_truncated: boolean;
  events_truncated: boolean;
  max_alerts: number;
  max_events: number;
  max_string_length: number;
  max_threat_indicators: number;
  untrusted_data_notice: string;
}

export interface IncidentEvidencePackage {
  incident: EvidenceIncidentSummary;
  alerts: EvidenceAlert[];
  mitre_summary: EvidenceMitreSummaryEntry[];
  timeline: EvidenceTimelineEvent[];
  metadata: EvidenceMetadata;
}

export interface IncidentEvidenceParams {
  max_alerts?: number;
  max_events?: number;
}
