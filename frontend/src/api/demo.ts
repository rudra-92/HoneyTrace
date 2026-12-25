import { apiRequest } from "./client";
import type {
  RunSimulationsRequest,
  ScenarioProtocol,
  SimulationRunSummary,
  SimulationScenarioDefinition,
} from "../types/demo";

export function listDemoScenarios(
  protocol?: ScenarioProtocol,
  signal?: AbortSignal
): Promise<SimulationScenarioDefinition[]> {
  return apiRequest<SimulationScenarioDefinition[]>("/api/v1/demo/scenarios", {
    method: "GET",
    params: protocol ? { protocol } : undefined,
    signal,
  });
}

export function runDemoScenarios(
  payload: RunSimulationsRequest,
  signal?: AbortSignal
): Promise<SimulationRunSummary> {
  return apiRequest<SimulationRunSummary>("/api/v1/demo/scenarios/run", {
    method: "POST",
    body: payload,
    signal,
  });
}

export function listDemoHistory(
  limit = 25,
  signal?: AbortSignal
): Promise<SimulationRunSummary[]> {
  return apiRequest<SimulationRunSummary[]>("/api/v1/demo/history", {
    method: "GET",
    params: { limit },
    signal,
  });
}
