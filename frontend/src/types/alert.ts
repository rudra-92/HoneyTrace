import type { EventResponse } from "./event";
import type { AlertResponse, AlertSeverity, AlertStatus } from "./incident";

export type { AlertResponse, AlertSeverity, AlertStatus };

export interface AlertDetailResponse extends AlertResponse {
  events: EventResponse[];
}

export interface AlertListParams {
  severity?: AlertSeverity;
  status?: AlertStatus;
  rule_id?: string;
  honeypot_id?: string;
  source_ip?: string;
  technique_id?: string;
  tactic?: string;
  skip?: number;
  limit?: number;
}
