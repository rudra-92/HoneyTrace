export type ScenarioProtocol = "http" | "ssh" | "database";
export type ScenarioSeverity = "low" | "medium" | "high" | "critical";
export type ExecutionStatus = "completed" | "partial_failure" | "failed";

export interface SimulationScenarioDefinition {
  scenario_id: string;
  name: string;
  protocol: ScenarioProtocol;
  description: string;
  expected_rule_id: string;
  expected_severity: ScenarioSeverity;
  target: string;
  mitre_technique_id: string | null;
  safety_note: string;
}

export interface RunSimulationsRequest {
  scenario_ids: string[];
  simulation_id?: string | null;
}

export interface ScenarioActionOutcome {
  action: string;
  target: string;
  status: "ok" | "error";
  http_status: number | null;
  executed: boolean | null;
  detail: string;
}

export interface ScenarioExecutionResult {
  scenario_id: string;
  name: string;
  protocol: ScenarioProtocol;
  target: string;
  expected_rule_id: string;
  status: ExecutionStatus;
  duration_ms: number;
  actions_attempted: number;
  actions_succeeded: number;
  actions_failed: number;
  outcomes: ScenarioActionOutcome[];
  error: string | null;
}

export interface SimulationRunSummary {
  run_id: string;
  simulation_id: string;
  started_at: string;
  completed_at: string;
  duration_ms: number;
  status: ExecutionStatus;
  total_scenarios: number;
  completed_scenarios: number;
  partial_failure_scenarios: number;
  failed_scenarios: number;
  events_for_simulation: number;
  alerts_for_simulation: number;
  incidents_for_simulation: number;
  scenario_results: ScenarioExecutionResult[];
}
