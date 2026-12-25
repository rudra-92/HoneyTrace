export type EventSeverity = "low" | "medium" | "high" | "critical";

export interface EventResponse {
  event_id: string;
  honeypot_id: string;
  event_type: string;
  timestamp_utc: string;
  source_ip: string;
  session_id: string | null;
  severity: EventSeverity;
  threat_indicators: unknown[];
  details: Record<string, unknown>;
  created_at: string;
}

export interface EventListParams {
  honeypot_id?: string;
  severity?: EventSeverity;
  event_type?: string;
  source_ip?: string;
  from_ts?: string;
  to_ts?: string;
  q?: string;
  skip?: number;
  limit?: number;
}
