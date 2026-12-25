export type IncidentSeverity = "low" | "medium" | "high" | "critical";
export type IncidentStatus = "open" | "investigating" | "resolved";

export type AlertSeverity = "low" | "medium" | "high" | "critical";
export type AlertStatus = "open" | "investigating" | "resolved";

export type MitreClassification =
  | "attack_behavior"
  | "unmapped_insufficient_evidence"
  | "deception_tripwire";

export interface MitreMappingResponse {
  technique_id: string;
  technique_name: string;
  tactic_id: string;
  tactic: string;
  mapping_status: "suspected";
  rationale: string;
  caveat: string;
  reference_url: string | null;
}

export interface AlertResponse {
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
  created_at: string;
  mitre_mappings: MitreMappingResponse[];
  mitre_classification: MitreClassification | null;
  unmapped_reason: string | null;
  analytical_note: string | null;
}

export interface IncidentResponse {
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

export interface IncidentDetailResponse extends IncidentResponse {
  alerts: AlertResponse[];
}

export interface IncidentListParams {
  severity?: IncidentSeverity;
  status?: IncidentStatus;
  source_ip?: string;
  simulation_id?: string;
  honeypot_id?: string;
  skip?: number;
  limit?: number;
}
