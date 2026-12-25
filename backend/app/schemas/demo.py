"""Pydantic schemas for the Phase C Multi-Vector Attack Simulation Runner."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

ScenarioProtocol = Literal["http", "ssh", "database"]
ScenarioSeverity = Literal["low", "medium", "high", "critical"]
ExecutionStatus = Literal["completed", "partial_failure", "failed"]


class SimulationScenarioDefinition(BaseModel):
    """Public metadata describing a single executable local honeypot attack scenario."""

    scenario_id: str
    name: str
    protocol: ScenarioProtocol
    description: str
    expected_rule_id: str
    expected_severity: ScenarioSeverity
    target: str
    mitre_technique_id: str | None = None
    safety_note: str


class RunSimulationsRequest(BaseModel):
    """Request payload for running one or more selected attack scenarios."""

    scenario_ids: list[str] = Field(..., min_length=1, max_length=25)
    simulation_id: str | None = Field(default=None, min_length=3, max_length=80)


class ScenarioActionOutcome(BaseModel):
    """Actual recorded outcome for a single step/request sent to a local decoy."""

    action: str
    target: str
    status: Literal["ok", "error"]
    http_status: int | None = None
    executed: bool | None = None
    detail: str


class ScenarioExecutionResult(BaseModel):
    """Actual execution result for a single attack scenario (never fabricated)."""

    scenario_id: str
    name: str
    protocol: ScenarioProtocol
    target: str
    expected_rule_id: str
    status: ExecutionStatus
    duration_ms: float
    actions_attempted: int
    actions_succeeded: int
    actions_failed: int
    outcomes: list[ScenarioActionOutcome] = Field(default_factory=list)
    error: str | None = None


class SimulationRunSummary(BaseModel):
    """Aggregated result summary for one simulation run (individual or batch)."""

    run_id: UUID
    simulation_id: str
    started_at: datetime
    completed_at: datetime
    duration_ms: float
    status: ExecutionStatus
    total_scenarios: int
    completed_scenarios: int
    partial_failure_scenarios: int
    failed_scenarios: int
    events_for_simulation: int = 0
    alerts_for_simulation: int = 0
    incidents_for_simulation: int = 0
    scenario_results: list[ScenarioExecutionResult] = Field(default_factory=list)
