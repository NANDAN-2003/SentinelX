"""Version 1 API router aggregation."""

from fastapi import APIRouter

from app.api.v1 import (
    audit,
    auth,
    dashboard,
    detections,
    health,
    incidents,
    mitre,
    responses,
    simulations,
    splunk,
    validations,
)

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(dashboard.router)
api_router.include_router(detections.router)
api_router.include_router(mitre.router)
api_router.include_router(splunk.router)
api_router.include_router(validations.router)
api_router.include_router(simulations.router)
api_router.include_router(incidents.router)
api_router.include_router(responses.router)
api_router.include_router(audit.router)
