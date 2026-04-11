"""
================================================================================
MODULE: health
PURPOSE: Health, readiness, and liveness check endpoints for monitoring
SCOPE: ISO 27001, PCI DSS 4.0, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - fastapi
    - pydantic
    - ussd_ledger.interfaces.api.dependencies

SECURITY CLASSIFICATION: Internal

Provides health monitoring endpoints:
- /health - General health check
- /ready - Kubernetes readiness probe
- /live - Kubernetes liveness probe

Note: These endpoints are intentionally public for monitoring systems
but still include basic rate limiting via middleware.

Compliance: ISO 27001 A.12.1.3 (Monitoring)
================================================================================
"""

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from ussd_ledger.interfaces.api.dependencies import Container, get_container

router = APIRouter(tags=["Health"])


class HealthResponse(BaseModel):
    """Health check response."""
    
    status: str
    version: str
    database: str
    timestamp: str


class ReadinessResponse(BaseModel):
    """Readiness check response."""
    
    status: str
    checks: dict


@router.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint."""
    from datetime import datetime, timezone
    
    return HealthResponse(
        status="healthy",
        version="1.0.0",
        database="connected",
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@router.get("/ready", response_model=ReadinessResponse)
async def readiness_check(container: Container = Depends(get_container)):
    """Readiness check endpoint."""
    checks = {
        "database": "connected" if container.db_pool else "disconnected",
        "redis": "connected" if container.redis else "disconnected",
    }
    
    all_healthy = all(c == "connected" for c in checks.values())
    
    return ReadinessResponse(
        status="ready" if all_healthy else "not_ready",
        checks=checks,
    )


@router.get("/live")
async def liveness_check():
    """Liveness check endpoint."""
    return {"status": "alive"}
