"""Simulations API — run events through the pipeline in simulation mode."""

import json
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import CurrentUser, require_role
from app.models.database import get_db
from app.models.simulation import (
    SimulationRunORM,
    SimulationResultORM,
    SimulationRunResponse,
    SimulationResultResponse,
)
from app.services.simulation_engine import SimulationEngine

router = APIRouter(tags=["simulations"])


@router.post("/simulations", status_code=201, response_model=SimulationRunResponse)
async def create_simulation(
    body: dict,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_role("responder")),
):
    mode = body.get("mode")
    if mode not in ("single_event", "batch_replay"):
        raise HTTPException(status_code=400, detail="mode must be 'single_event' or 'batch_replay'")

    run_id = str(uuid.uuid4())
    config = body.get("config", {})

    run = SimulationRunORM(
        id=run_id,
        name=body.get("name", "Untitled Simulation"),
        mode=mode,
        status="running",
        config=json.dumps(config),
        total_events=0,
        created_by=user.username,
        created_at=datetime.now(timezone.utc),
        summary=json.dumps({}),
    )
    db.add(run)
    await db.commit()

    engine = SimulationEngine(db)

    if mode == "single_event":
        event = body.get("event", {})
        results = await engine.run_single_event(event, config, run_id)

        # Compute summary
        result_types: dict[str, int] = {}
        for r in results:
            result_types[r.result_type] = result_types.get(r.result_type, 0) + 1

        run.total_events = 1
        run.status = "completed"
        run.completed_at = datetime.now(timezone.utc)
        run.summary = json.dumps({
            "total_events": 1,
            "total_results": len(results),
            "result_types": result_types,
        })
        await db.commit()
    else:
        # batch_replay — engine updates the run internally
        await engine.run_batch_replay(config, run_id)

    # Refresh
    await db.refresh(run)
    return SimulationRunResponse.model_validate(run)


@router.get("/simulations", response_model=list[SimulationRunResponse])
async def list_simulations(
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_role("viewer")),
):
    result = await db.execute(
        select(SimulationRunORM).order_by(SimulationRunORM.created_at.desc())
    )
    runs = list(result.scalars().all())
    return [SimulationRunResponse.model_validate(r) for r in runs]


@router.get("/simulations/{run_id}", response_model=SimulationRunResponse)
async def get_simulation(
    run_id: str,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_role("viewer")),
):
    result = await db.execute(
        select(SimulationRunORM).where(SimulationRunORM.id == run_id)
    )
    run = result.scalar_one_or_none()
    if not run:
        raise HTTPException(status_code=404, detail="Simulation run not found")
    return SimulationRunResponse.model_validate(run)


@router.get("/simulations/{run_id}/results", response_model=list[SimulationResultResponse])
async def get_simulation_results(
    run_id: str,
    result_type: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_role("viewer")),
):
    # Verify run exists
    run_result = await db.execute(
        select(SimulationRunORM).where(SimulationRunORM.id == run_id)
    )
    if not run_result.scalar_one_or_none():
        raise HTTPException(status_code=404, detail="Simulation run not found")

    query = select(SimulationResultORM).where(SimulationResultORM.run_id == run_id)
    if result_type:
        query = query.where(SimulationResultORM.result_type == result_type)
    query = query.order_by(SimulationResultORM.created_at.asc())

    result = await db.execute(query)
    results = list(result.scalars().all())
    return [SimulationResultResponse.model_validate(r) for r in results]


@router.delete("/simulations/{run_id}", status_code=204)
async def delete_simulation(
    run_id: str,
    db: AsyncSession = Depends(get_db),
    user: CurrentUser = Depends(require_role("commander")),
):
    result = await db.execute(
        select(SimulationRunORM).where(SimulationRunORM.id == run_id)
    )
    run = result.scalar_one_or_none()
    if not run:
        raise HTTPException(status_code=404, detail="Simulation run not found")

    await db.execute(
        delete(SimulationResultORM).where(SimulationResultORM.run_id == run_id)
    )
    await db.delete(run)
    await db.commit()
