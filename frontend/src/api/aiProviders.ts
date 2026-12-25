import { apiRequest } from "./client";
import type {
  AIProviderId,
  AIProviderStatusResponse,
  AIProviderTestResponse,
  DefaultAIProviderResponse,
} from "../types/aiProvider";

export function listAIProviders(
  signal?: AbortSignal
): Promise<AIProviderStatusResponse[]> {
  return apiRequest<AIProviderStatusResponse[]>("/api/v1/ai/providers", {
    method: "GET",
    signal,
  });
}

export function testAIProviderConnection(
  providerId: AIProviderId,
  model?: string,
  signal?: AbortSignal
): Promise<AIProviderTestResponse> {
  return apiRequest<AIProviderTestResponse>(
    `/api/v1/ai/providers/${encodeURIComponent(providerId)}/test`,
    {
      method: "POST",
      body: model ? { model } : {},
      signal,
    }
  );
}

export function setDefaultAIProvider(
  providerId: AIProviderId,
  model?: string,
  signal?: AbortSignal
): Promise<DefaultAIProviderResponse> {
  return apiRequest<DefaultAIProviderResponse>("/api/v1/ai/providers/default", {
    method: "PUT",
    body: { provider_id: providerId, ...(model ? { model } : {}) },
    signal,
  });
}
