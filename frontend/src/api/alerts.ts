import { apiRequest } from "./client";
import type {
  AlertDetailResponse,
  AlertListParams,
  AlertResponse,
  AlertStatus,
} from "../types/alert";

export function listAlerts(
  params?: AlertListParams,
  signal?: AbortSignal
): Promise<AlertResponse[]> {
  return apiRequest<AlertResponse[]>("/api/v1/alerts", {
    method: "GET",
    params,
    signal,
  });
}

export function getAlertDetails(
  alertId: string,
  signal?: AbortSignal
): Promise<AlertDetailResponse> {
  return apiRequest<AlertDetailResponse>(
    `/api/v1/alerts/${encodeURIComponent(alertId)}`,
    {
      method: "GET",
      signal,
    }
  );
}

export function updateAlertStatus(
  alertId: string,
  status: AlertStatus,
  signal?: AbortSignal
): Promise<AlertResponse> {
  return apiRequest<AlertResponse>(
    `/api/v1/alerts/${encodeURIComponent(alertId)}/status`,
    {
      method: "PATCH",
      body: { status },
      signal,
    }
  );
}
