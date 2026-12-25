export type HoneytokenStatus = "active" | "triggered" | "revoked";
export type HoneytokenSeverity = "low" | "medium" | "high" | "critical";

export interface HoneytokenCreate {
  label: string;
  token_type: string;
  placement: string;
  severity: HoneytokenSeverity;
}

export interface HoneytokenResponse {
  honeytoken_id: string;
  label: string;
  token_type: string;
  token_hint: string;
  placement: string;
  status: HoneytokenStatus;
  trigger_count: number;
  last_triggered_at: string | null;
  severity: HoneytokenSeverity;
  created_at: string;
  updated_at: string;
}

export interface HoneytokenCreatedResponse extends HoneytokenResponse {
  token: string;
}

export interface HoneytokenInteractionResponse {
  event_id: string;
  alert_id: string;
  honeypot_id: string;
  event_type: string;
  source_ip: string;
  timestamp_utc: string;
  severity: HoneytokenSeverity;
  alert_title: string;
  alert_status: string;
  created_at: string;
}

export interface HoneytokenListParams {
  status?: HoneytokenStatus;
  token_type?: string;
  severity?: HoneytokenSeverity;
  skip?: number;
  limit?: number;
}
