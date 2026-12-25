import { apiRequest } from "./client";
import type { EventListParams, EventResponse } from "../types/event";

export function listEvents(
  params?: EventListParams,
  signal?: AbortSignal
): Promise<EventResponse[]> {
  return apiRequest<EventResponse[]>("/api/v1/events", {
    method: "GET",
    params,
    signal,
  });
}

export function getEventById(
  eventId: string,
  signal?: AbortSignal
): Promise<EventResponse> {
  return apiRequest<EventResponse>(
    `/api/v1/events/${encodeURIComponent(eventId)}`,
    {
      method: "GET",
      signal,
    }
  );
}
