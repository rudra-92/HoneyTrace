"""API routes for the Phase C Multi-Vector Attack Simulation Runner."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.schemas.demo import (
    RunSimulationsRequest,
    ScenarioProtocol,
    SimulationRunSummary,
    SimulationScenarioDefinition,
)
from app.services.demo_service import (
    SimulationSafetyError,
    UnknownScenarioError,
    execute_simulations,
    list_simulation_history,
    list_simulation_scenarios,
)

demo_router = APIRouter(prefix="/api/v1/demo", tags=["demo-simulations"])


@demo_router.get(
    "/scenarios",
    response_model=list[SimulationScenarioDefinition],
    status_code=status.HTTP_200_OK,
    summary="List all 25 local honeypot attack simulation scenarios",
)
def get_demo_scenarios_endpoint(
    protocol: Annotated[
        ScenarioProtocol | None,
        Query(description="Optional filter: http, ssh, or database."),
    ] = None,
) -> list[SimulationScenarioDefinition]:
    """Return the catalog of 25 loopback-only simulation scenarios."""
    return list_simulation_scenarios(protocol=protocol)


@demo_router.post(
    "/scenarios/run",
    response_model=SimulationRunSummary,
    status_code=status.HTTP_200_OK,
    summary="Execute one or more selected attack scenarios against local decoys",
)
def run_demo_scenarios_endpoint(
    payload: RunSimulationsRequest,
    db: Session = Depends(get_db),
) -> SimulationRunSummary:
    """Send real loopback traffic to the selected local decoy services and report actual outcomes."""
    try:
        return execute_simulations(
            payload.scenario_ids,
            simulation_id=payload.simulation_id,
            db=db,
        )
    except UnknownScenarioError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except SimulationSafetyError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@demo_router.get(
    "/history",
    response_model=list[SimulationRunSummary],
    status_code=status.HTTP_200_OK,
    summary="List recent simulation execution history",
)
def get_demo_history_endpoint(
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> list[SimulationRunSummary]:
    """Return bounded in-memory simulation execution history, newest first."""
    return list_simulation_history(limit=limit)


__all__ = ["demo_router"]
