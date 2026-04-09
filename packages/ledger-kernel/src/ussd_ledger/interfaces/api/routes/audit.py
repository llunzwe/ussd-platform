"""Audit API routes - Audit Trail and Compliance Logging.

Provides endpoints for:
- Querying audit trail
- Viewing compliance events
- Exporting audit logs
- Integrity verification
"""

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from ussd_ledger.infrastructure.observability.audit_logger import get_audit_logger
from ussd_ledger.infrastructure.persistence.postgresql.audit_repositories import (
    PostgresqlAuditTrailRepository,
)
from ussd_ledger.infrastructure.security.auth import TokenPayload
from ussd_ledger.interfaces.api.dependencies import Container, get_container
from ussd_ledger.interfaces.api.middleware.auth import RequireAuth
from ussd_ledger.interfaces.api.middleware.rate_limit import get_default_limiter

router = APIRouter(tags=["Audit & Compliance"])

# Rate limiter for audit endpoints
_audit_limiter = get_default_limiter()


async def rate_limit_audit(request: Request):
    """Rate limiting dependency for audit endpoints (10/min)."""
    allowed, headers = await _audit_limiter.is_allowed(
        request, 
        custom_key=f"audit:{request.client.host if request.client else 'unknown'}"
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
            headers={"Retry-After": "60"},
        )


# =============================================================================
# Audit Trail Models
# =============================================================================

class AuditTrailEntry(BaseModel):
    """Audit trail entry response."""
    
    audit_id: UUID
    table_name: str
    record_id: Optional[str]
    action: str
    old_values: Optional[Dict[str, Any]]
    new_values: Optional[Dict[str, Any]]
    changed_by: Optional[str]
    application_id: Optional[UUID]
    session_id: Optional[UUID]
    ip_address: Optional[str]
    timestamp: str
    checksum: str


class AuditTrailListResponse(BaseModel):
    """Audit trail list response."""
    
    items: List[AuditTrailEntry]
    total_count: int
    limit: int
    offset: int


class AuditQueryParams:
    """Audit query parameters."""
    
    def __init__(
        self,
        table_name: Optional[str] = None,
        action: Optional[str] = None,
        record_id: Optional[str] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0),
    ):
        self.table_name = table_name
        self.action = action
        self.record_id = record_id
        self.start_date = start_date
        self.end_date = end_date
        self.limit = limit
        self.offset = offset


# =============================================================================
# Dependency Injection
# =============================================================================

def get_audit_repo(
    container: Container = Depends(get_container),
) -> PostgresqlAuditTrailRepository:
    """Get audit trail repository."""
    if not container.db_pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database not initialized",
        )
    return PostgresqlAuditTrailRepository(container.db_pool)


# =============================================================================
# Audit Trail Endpoints
# =============================================================================

@router.get(
    "/trail",
    response_model=AuditTrailListResponse,
    summary="Query Audit Trail",
    description="Query audit trail with filters. Rate limited to 10/min.",
)
async def query_audit_trail(
    http_request: Request,
    application_id: Optional[UUID] = None,
    params: AuditQueryParams = Depends(),
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlAuditTrailRepository = Depends(get_audit_repo),
):
    await rate_limit_audit(http_request)
    """
    Query audit trail with various filters.
    
    Available filters:
    - table_name: Filter by table (e.g., 'core.accounts')
    - action: Filter by action (INSERT, UPDATE, DELETE)
    - record_id: Filter by specific record
    - start_date/end_date: Date range filter
    """
    audit_logger = get_audit_logger()
    
    # Log audit access
    await audit_logger.log_security_event(
        event_type="AUDIT_TRAIL_ACCESSED",
        user_id=str(token_payload.user_id),
        application_id=str(token_payload.application_id),
        details={
            "table_name": params.table_name,
            "action": params.action,
            "record_id": params.record_id,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    result = await repo.query(
        application_id=application_id,
        table_name=params.table_name,
        action=params.action,
        record_id=params.record_id,
        start_date=params.start_date,
        end_date=params.end_date,
        limit=params.limit,
        offset=params.offset,
    )
    
    items = [
        AuditTrailEntry(
            audit_id=row["audit_id"],
            table_name=row["table_name"],
            record_id=row.get("record_id"),
            action=row["action"],
            old_values=row.get("old_values"),
            new_values=row.get("new_values"),
            changed_by=row.get("changed_by"),
            application_id=row.get("application_id"),
            session_id=row.get("session_id"),
            ip_address=row.get("ip_address"),
            timestamp=row["timestamp"].isoformat() if row.get("timestamp") else "",
            checksum=row.get("checksum", ""),
        )
        for row in result["items"]
    ]
    
    return AuditTrailListResponse(
        items=items,
        total_count=result["total_count"],
        limit=params.limit,
        offset=params.offset,
    )


@router.get(
    "/trail/{audit_id}",
    response_model=AuditTrailEntry,
    summary="Get Audit Entry",
    description="Get a specific audit trail entry. Rate limited to 10/min.",
)
async def get_audit_entry(
    http_request: Request,
    audit_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlAuditTrailRepository = Depends(get_audit_repo),
):
    await rate_limit_audit(http_request)
    """Get audit trail entry by ID."""
    audit_logger = get_audit_logger()
    
    entry = await repo.get_by_id(audit_id)
    
    if not entry:
        await audit_logger.log_security_event(
            event_type="AUDIT_ENTRY_NOT_FOUND",
            user_id=str(token_payload.user_id),
            application_id=str(token_payload.application_id),
            details={"audit_id": str(audit_id)},
            ip_address=http_request.client.host if http_request.client else None,
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Audit entry not found",
        )
    
    await audit_logger.log_security_event(
        event_type="AUDIT_ENTRY_ACCESSED",
        user_id=str(token_payload.user_id),
        application_id=str(token_payload.application_id),
        details={"audit_id": str(audit_id)},
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return AuditTrailEntry(
        audit_id=entry["audit_id"],
        table_name=entry["table_name"],
        record_id=entry.get("record_id"),
        action=entry["action"],
        old_values=entry.get("old_values"),
        new_values=entry.get("new_values"),
        changed_by=entry.get("changed_by"),
        application_id=entry.get("application_id"),
        session_id=entry.get("session_id"),
        ip_address=entry.get("ip_address"),
        timestamp=entry["timestamp"].isoformat() if entry.get("timestamp") else "",
        checksum=entry.get("checksum", ""),
    )


@router.get(
    "/trail/record/{table_name}/{record_id}",
    response_model=AuditTrailListResponse,
    summary="Get Record History",
    description="Get audit history for a specific record. Rate limited to 10/min.",
)
async def get_record_history(
    http_request: Request,
    table_name: str,
    record_id: str,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlAuditTrailRepository = Depends(get_audit_repo),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    await rate_limit_audit(http_request)
    """Get audit trail history for a specific record."""
    audit_logger = get_audit_logger()
    
    # Log record history access
    await audit_logger.log_security_event(
        event_type="RECORD_HISTORY_ACCESSED",
        user_id=str(token_payload.user_id),
        application_id=str(token_payload.application_id),
        details={
            "table_name": table_name,
            "record_id": record_id,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    result = await repo.get_record_history(
        table_name=table_name,
        record_id=record_id,
        limit=limit,
        offset=offset,
    )
    
    items = [
        AuditTrailEntry(
            audit_id=row["audit_id"],
            table_name=row["table_name"],
            record_id=row.get("record_id"),
            action=row["action"],
            old_values=row.get("old_values"),
            new_values=row.get("new_values"),
            changed_by=row.get("changed_by"),
            application_id=row.get("application_id"),
            session_id=row.get("session_id"),
            ip_address=row.get("ip_address"),
            timestamp=row["timestamp"].isoformat() if row.get("timestamp") else "",
            checksum=row.get("checksum", ""),
        )
        for row in result["items"]
    ]
    
    return AuditTrailListResponse(
        items=items,
        total_count=result["total_count"],
        limit=limit,
        offset=offset,
    )


@router.post(
    "/verify",
    summary="Verify Audit Integrity",
    description="Verify audit trail integrity using checksums. Rate limited to 10/min.",
)
async def verify_audit_integrity(
    http_request: Request,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlAuditTrailRepository = Depends(get_audit_repo),
):
    await rate_limit_audit(http_request)
    """
    Verify audit trail integrity.
    
    Checks checksums to detect tampering.
    Returns list of any failed verifications.
    """
    audit_logger = get_audit_logger()
    
    result = await repo.verify_integrity(
        start_date=start_date,
        end_date=end_date,
    )
    
    integrity_status = "passed" if result["failed_count"] == 0 else "failed"
    
    # Log integrity check
    await audit_logger.log_security_event(
        event_type="AUDIT_INTEGRITY_CHECK",
        user_id=str(token_payload.user_id),
        application_id=str(token_payload.application_id),
        details={
            "integrity_status": integrity_status,
            "verified_count": result["verified_count"],
            "failed_count": result["failed_count"],
            "start_date": start_date.isoformat() if start_date else None,
            "end_date": end_date.isoformat() if end_date else None,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    # Alert if integrity check failed
    if result["failed_count"] > 0:
        await audit_logger.log_security_event(
            event_type="AUDIT_INTEGRITY_FAILED",
            user_id=str(token_payload.user_id),
            application_id=str(token_payload.application_id),
            details={
                "failed_count": result["failed_count"],
                "failed_entries": result.get("failed_entries", []),
            },
            ip_address=http_request.client.host if http_request.client else None,
        )
    
    return {
        "verified_count": result["verified_count"],
        "failed_count": result["failed_count"],
        "failed_entries": result.get("failed_entries", []),
        "integrity_status": integrity_status,
    }
