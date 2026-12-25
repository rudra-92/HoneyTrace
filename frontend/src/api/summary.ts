import { apiRequest } from "./client";

export interface AlertSeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface SystemSummaryResponse {
  total_events: number;
  total_alerts: number;
  total_incidents: number;
  total_honeytokens: number;
  total_fingerprints: number;
  total_fingerprint_links: number;
  total_ai_reports: number;
  alerts_by_severity: AlertSeverityCounts;
}

export interface BackendHealthResponse {
  status: "ok" | "degraded";
  service: string;
  version: string;
  environment: string;
}

export function getSystemSummary(signal?: AbortSignal): Promise<SystemSummaryResponse> {
  return apiRequest<SystemSummaryResponse>("/api/v1/summary", {
    method: "GET",
    signal,
  });
}

export function getBackendHealth(signal?: AbortSignal): Promise<BackendHealthResponse> {
  return apiRequest<BackendHealthResponse>("/health", {
    method: "GET",
    signal,
  });
}
