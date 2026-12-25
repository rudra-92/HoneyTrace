import { apiRequest } from "./client";
import type { AIProviderId } from "../types/aiProvider";
import type { InvestigationReportResponse } from "../types/investigationReport";

export interface AnalyzeIncidentParams {
  max_alerts?: number;
  max_events?: number;
}

export interface AnalyzeIncidentBody {
  provider?: AIProviderId;
  model?: string;
}

export interface ListIncidentReportsParams {
  skip?: number;
  limit?: number;
}

export function analyzeIncident(
  incidentId: string,
  params?: AnalyzeIncidentParams,
  signal?: AbortSignal,
  body?: AnalyzeIncidentBody
): Promise<InvestigationReportResponse> {
  return apiRequest<InvestigationReportResponse>(
    `/api/v1/incidents/${encodeURIComponent(incidentId)}/analyze`,
    {
      method: "POST",
      params,
      body: body ?? {},
      signal,
    }
  );
}

export function listIncidentReports(
  incidentId: string,
  params?: ListIncidentReportsParams,
  signal?: AbortSignal
): Promise<InvestigationReportResponse[]> {
  return apiRequest<InvestigationReportResponse[]>(
    `/api/v1/incidents/${encodeURIComponent(incidentId)}/reports`,
    {
      method: "GET",
      params,
      signal,
    }
  );
}

export function getInvestigationReport(
  reportId: string,
  incidentId: string,
  signal?: AbortSignal
): Promise<InvestigationReportResponse> {
  return apiRequest<InvestigationReportResponse>(
    `/api/v1/investigation-reports/${encodeURIComponent(reportId)}`,
    {
      method: "GET",
      params: { incident_id: incidentId },
      signal,
    }
  );
}
