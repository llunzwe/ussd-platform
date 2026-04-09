"""
================================================================================
MODULE: batch_secured
PURPOSE: SECURED Batch Operations API routes for bulk processing
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - fastapi
    - pydantic
    - ussd_ledger.infrastructure.security.auth
    - ussd_ledger.interfaces.api.middleware.auth
    - ussd_ledger.interfaces.api.middleware.security_bundle

SECURITY CLASSIFICATION: Internal/Confidential

Provides secure batch job management:
- Batch job creation with strict rate limits
- Batch job listing and retrieval
- Batch job cancellation

Security Features:
- JWT authentication with permission-based access
- Strict rate limiting (5 requests/minute for creation)
- Input validation for job types and callback URLs
================================================================================
"""

from datetime import datetime
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from ussd_ledger.infrastructure.security.auth import TokenPayload
from ussd_ledger.interfaces.api.middleware.auth import RequireAuth, require_permission, require_scope
from ussd_ledger.interfaces.api.middleware.security_bundle import with_rate_limit
from ussd_ledger.interfaces.api.dependencies import Container, get_container
from ussd_ledger.infrastructure.persistence.postgresql.batch_repositories import (
    PostgresqlBatchJobRepository,
    PostgresqlControlBatchRepository,
)
from ussd_ledger.infrastructure.observability.audit_logger import (
    AuditLogger,
    AuditEventType,
    get_audit_logger,
)

router = APIRouter(tags=["Batch Operations"])


class BatchJobRequest(BaseModel):
    """Batch job request."""
    
    job_type: str = Field(..., pattern=r'^(payment|transfer|notification|report)$')
    items: List[dict] = Field(..., min_items=1, max_items=1000)
    scheduled_at: Optional[datetime] = None
    callback_url: Optional[str] = Field(None, pattern=r'^https?://')


class BatchJobResponse(BaseModel):
    """Batch job response."""
    
    batch_id: UUID
    status: str
    total_items: int
    processed_items: int
    failed_items: int
    created_at: str


@router.post(
    "/jobs",
    response_model=BatchJobResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Batch Job",
    dependencies=[Depends(require_permission("batch:create"))],
)
@with_rate_limit(requests=5, window=60)
async def create_batch_job(
    request: BatchJobRequest,
    token: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """Create batch job (admin only)."""
    repo = container.batch_job_repository()
    
    batch_id = await repo.create_batch(
        batch_type=request.job_type,
        parameters={
            "items": request.items,
            "callback_url": request.callback_url,
            "created_by": token.sub if hasattr(token, 'sub') else None,
        },
        created_by=token.sub if hasattr(token, 'sub') else None,
        scheduled_at=request.scheduled_at,
    )
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.DATA_CREATED,
        actor_id=UUID(token.sub) if hasattr(token, 'sub') and token.sub else None,
        actor_type="admin",
        target_type="batch_job",
        target_id=batch_id,
        action="create_batch_job",
        action_status="success",
        data_summary=f"Created {request.job_type} batch job with {len(request.items)} items",
    )
    
    return BatchJobResponse(
        batch_id=batch_id,
        status="pending",
        total_items=len(request.items),
        processed_items=0,
        failed_items=0,
        created_at=datetime.now().isoformat(),
    )


@router.get(
    "/jobs",
    response_model=List[BatchJobResponse],
    summary="List Batch Jobs",
    dependencies=[Depends(require_scope("batch:read"))],
)
@with_rate_limit(requests=30, window=60)
async def list_batch_jobs(
    token: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
    status: Optional[str] = None,
    job_type: Optional[str] = None,
):
    """List batch jobs."""
    from ussd_ledger.domain.ports.repositories import Pagination
    
    repo = container.batch_job_repository()
    pagination = Pagination(limit=50, offset=0)
    result = await repo.list_jobs(status=status, batch_type=job_type, pagination=pagination)
    
    return [
        BatchJobResponse(
            batch_id=job.batch_id,
            status=job.status,
            total_items=job.total_items,
            processed_items=job.processed_items,
            failed_items=job.failed_items,
            created_at=job.created_at.isoformat() if job.created_at else datetime.now().isoformat(),
        )
        for job in result.items
    ]


@router.get(
    "/jobs/{batch_id}",
    response_model=BatchJobResponse,
    summary="Get Batch Job",
    dependencies=[Depends(require_scope("batch:read"))],
)
@with_rate_limit(requests=50, window=60)
async def get_batch_job(
    batch_id: UUID,
    token: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """Get batch job details."""
    repo = container.batch_job_repository()
    job = await repo.get_by_id(batch_id)
    
    if not job:
        raise HTTPException(status_code=404, detail="Batch job not found")
    
    return BatchJobResponse(
        batch_id=job.batch_id,
        status=job.status,
        total_items=job.total_items,
        processed_items=job.processed_items,
        failed_items=job.failed_items,
        created_at=job.created_at.isoformat() if job.created_at else datetime.now().isoformat(),
    )


@router.post(
    "/jobs/{batch_id}/cancel",
    summary="Cancel Batch Job",
    dependencies=[Depends(require_permission("batch:cancel"))],
)
@with_rate_limit(requests=5, window=300)
async def cancel_batch_job(
    batch_id: UUID,
    token: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """Cancel batch job."""
    repo = container.batch_job_repository()
    
    # Verify job exists
    job = await repo.get_by_id(batch_id)
    if not job:
        raise HTTPException(status_code=404, detail="Batch job not found")
    
    if job.status not in ["pending", "scheduled"]:
        raise HTTPException(
            status_code=400, 
            detail=f"Cannot cancel batch job with status: {job.status}"
        )
    
    await repo.cancel_batch(batch_id)
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.DATA_UPDATED,
        actor_id=UUID(token.sub) if hasattr(token, 'sub') and token.sub else None,
        actor_type="admin",
        target_type="batch_job",
        target_id=batch_id,
        action="cancel_batch_job",
        action_status="success",
        data_summary=f"Cancelled batch job {batch_id}",
    )
    
    return {"batch_id": str(batch_id), "status": "cancelled"}
