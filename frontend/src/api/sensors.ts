import { apiRequest } from "./client";
import type { SensorHealthResponse } from "../types/sensor";

export function listSensorsHealth(signal?: AbortSignal): Promise<SensorHealthResponse[]> {
  return apiRequest<SensorHealthResponse[]>("/api/v1/sensors/health", {
    method: "GET",
    signal,
  });
}

export function getSensorHealth(
  sensorId: string,
  signal?: AbortSignal
): Promise<SensorHealthResponse> {
  return apiRequest<SensorHealthResponse>(
    `/api/v1/sensors/${encodeURIComponent(sensorId)}/health`,
    {
      method: "GET",
      signal,
    }
  );
}
