export type SensorProtocol = "http" | "ssh" | "database";
export type SensorStatus = "online" | "offline" | "unknown";

export interface SensorHealthResponse {
  sensor_id: string;
  sensor_name: string;
  protocol: SensorProtocol;
  host: string;
  port: number;
  status: SensorStatus;
  heartbeat_timeout_seconds: number;
  seconds_since_heartbeat: number | null;
  last_heartbeat_at: string | null;
  last_event_at: string | null;
  total_events_received: number;
  last_successful_forward_at: string | null;
  consecutive_forwarding_failures: number | null;
  pending_event_count: number | null;
  created_at: string;
  updated_at: string;
}
