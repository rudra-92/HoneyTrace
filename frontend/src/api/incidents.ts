import { apiRequest } from "./client";
import type {
  IncidentDetailResponse,
  IncidentListParams,
  IncidentResponse,
  IncidentStatus,
} from "../types/incident";

export function listIncidents(
  params?: IncidentListParams,
  signal?: AbortSignal
): Promise<IncidentResponse[]> {
  return apiRequest<IncidentResponse[]>("/api/v1/incidents", {
    method: "GET",
    params,
    signal,
  });
}

export function getIncidentDetails(
  incidentId: string,
  signal?: AbortSignal
): Promise<IncidentDetailResponse> {
  return apiRequest<IncidentDetailResponse>(
    `/api/v1/incidents/${encodeURIComponent(incidentId)}`,
    {
      method: "GET",
      signal,
    }
  );
}

export function updateIncidentStatus(
  incidentId: string,
  status: IncidentStatus,
  signal?: AbortSignal
): Promise<IncidentResponse> {
  return apiRequest<IncidentResponse>(
    `/api/v1/incidents/${encodeURIComponent(incidentId)}/status`,
    {
      method: "PATCH",
      body: { status },
      signal,
    }
  );
}
