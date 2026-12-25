import { apiRequest } from "./client";
import type {
  BehavioralFingerprintResponse,
  FingerprintFeedbackUpdate,
  FingerprintLinkResponse,
  FingerprintListParams,
  FingerprintMatchListParams,
  FingerprintMatchResponse,
} from "../types/fingerprint";

export function listFingerprints(
  params?: FingerprintListParams,
  signal?: AbortSignal
): Promise<BehavioralFingerprintResponse[]> {
  return apiRequest<BehavioralFingerprintResponse[]>("/api/v1/fingerprints", {
    method: "GET",
    params,
    signal,
  });
}

export function getFingerprintMatches(
  fingerprintId: string,
  params?: FingerprintMatchListParams,
  signal?: AbortSignal
): Promise<FingerprintMatchResponse[]> {
  return apiRequest<FingerprintMatchResponse[]>(
    `/api/v1/fingerprints/${encodeURIComponent(fingerprintId)}/matches`,
    {
      method: "GET",
      params,
      signal,
    }
  );
}

export function updateFingerprintLinkFeedback(
  linkId: string,
  payload: FingerprintFeedbackUpdate,
  signal?: AbortSignal
): Promise<FingerprintLinkResponse> {
  return apiRequest<FingerprintLinkResponse>(
    `/api/v1/fingerprint-links/${encodeURIComponent(linkId)}/feedback`,
    {
      method: "PATCH",
      body: payload,
      signal,
    }
  );
}
