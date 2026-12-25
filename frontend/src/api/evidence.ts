import { apiRequest } from "./client";
import type {
  IncidentEvidencePackage,
  IncidentEvidenceParams,
} from "../types/evidence";

export function getIncidentEvidence(
  incidentId: string,
  params?: IncidentEvidenceParams,
  signal?: AbortSignal
): Promise<IncidentEvidencePackage> {
  return apiRequest<IncidentEvidencePackage>(
    `/api/v1/incidents/${encodeURIComponent(incidentId)}/evidence`,
    {
      method: "GET",
      params,
      signal,
    }
  );
}
