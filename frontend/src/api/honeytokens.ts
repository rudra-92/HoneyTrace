import { apiRequest } from "./client";
import type {
  HoneytokenCreate,
  HoneytokenCreatedResponse,
  HoneytokenInteractionResponse,
  HoneytokenListParams,
  HoneytokenResponse,
} from "../types/honeytoken";

export function listHoneytokens(
  params?: HoneytokenListParams,
  signal?: AbortSignal
): Promise<HoneytokenResponse[]> {
  return apiRequest<HoneytokenResponse[]>("/api/v1/honeytokens", {
    method: "GET",
    params,
    signal,
  });
}

export function getHoneytokenDetails(
  honeytokenId: string,
  signal?: AbortSignal
): Promise<HoneytokenResponse> {
  return apiRequest<HoneytokenResponse>(
    `/api/v1/honeytokens/${encodeURIComponent(honeytokenId)}`,
    {
      method: "GET",
      signal,
    }
  );
}

export function createHoneytoken(
  payload: HoneytokenCreate,
  signal?: AbortSignal
): Promise<HoneytokenCreatedResponse> {
  return apiRequest<HoneytokenCreatedResponse>("/api/v1/honeytokens", {
    method: "POST",
    body: payload,
    signal,
  });
}

export function revokeHoneytoken(
  honeytokenId: string,
  signal?: AbortSignal
): Promise<HoneytokenResponse> {
  return apiRequest<HoneytokenResponse>(
    `/api/v1/honeytokens/${encodeURIComponent(honeytokenId)}/revoke`,
    {
      method: "PATCH",
      signal,
    }
  );
}

export function getHoneytokenInteractions(
  honeytokenId: string,
  params?: { skip?: number; limit?: number },
  signal?: AbortSignal
): Promise<HoneytokenInteractionResponse[]> {
  return apiRequest<HoneytokenInteractionResponse[]>(
    `/api/v1/honeytokens/${encodeURIComponent(honeytokenId)}/interactions`,
    {
      method: "GET",
      params,
      signal,
    }
  );
}
