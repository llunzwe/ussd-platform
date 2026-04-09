"""GDPR compliance API routes.

Provides endpoints for:
- Consent management
- Data subject requests
- Right to erasure
- Data portability
- Processing activities (Article 30)

Rate limited to 10 requests per minute.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, EmailStr, Field, field_validator

from ussd_ledger.domain.ports.auth import AuthContext
from ussd_ledger.infrastructure.observability.audit_logger import get_audit_logger
from ussd_ledger.interfaces.api.dependencies import get_auth_context, get_container
from ussd_ledger.interfaces.api.middleware.rate_limit import get_default_limiter

router = APIRouter(tags=["GDPR Compliance"])

# Rate limiter for GDPR endpoints (10 requests per minute)
_gdpr_limiter = get_default_limiter()


async def rate_limit_gdpr(request: Request):
    """Rate limiting dependency for GDPR endpoints (10/min)."""
    allowed, headers = await _gdpr_limiter.is_allowed(
        request,
        custom_key=f"gdpr:{request.client.host if request.client else 'unknown'}"
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
            headers={"Retry-After": "60"},
        )


# =============================================================================
# Request/Response Models
# =============================================================================

class RecordConsentRequest(BaseModel):
    """Record consent request."""
    
    user_id: UUID
    consent_type: str = Field(..., min_length=1, max_length=50)
    consent_granted: bool
    consent_version: str = Field(..., min_length=1, max_length=20)
    ip_address: Optional[str] = Field(None, max_length=45)
    user_agent: Optional[str] = Field(None, max_length=500)
    metadata: Optional[Dict[str, Any]] = None


class ConsentResponse(BaseModel):
    """Consent response."""
    
    consent_id: UUID
    user_id: UUID
    consent_type: str
    consent_granted: bool
    consent_version: str
    recorded_at: str


class CreateDataRequest(BaseModel):
    """Create GDPR data subject request."""
    
    user_id: UUID
    request_type: str = Field(..., pattern="^(access|deletion|portability|rectification|restriction)$")
    description: Optional[str] = Field(None, max_length=1000)
    verification_method: Optional[str] = Field(None, max_length=100)
    
    @field_validator("request_type")
    @classmethod
    def validate_request_type(cls, v: str) -> str:
        allowed = {"access", "deletion", "portability", "rectification", "restriction"}
        if v not in allowed:
            raise ValueError(f"request_type must be one of {allowed}")
        return v


class DataRequestResponse(BaseModel):
    """Data subject request response."""
    
    request_id: UUID
    user_id: UUID
    request_type: str
    status: str
    created_at: str
    deadline_at: str


class UpdateRequestStatusRequest(BaseModel):
    """Update data request status request."""
    
    status: str = Field(..., pattern="^(pending|in_review|fulfilled|rejected|extended)$")
    processed_by: Optional[UUID] = None
    notes: Optional[str] = Field(None, max_length=1000)
    rejection_reason: Optional[str] = Field(None, max_length=500)


class RightToErasureRequest(BaseModel):
    """Right to erasure (deletion) request."""
    
    user_id: UUID
    reason: str = Field(..., min_length=1, max_length=500)
    include_backups: bool = False
    verification_documents: Optional[List[str]] = None


class RightToErasureResponse(BaseModel):
    """Right to erasure response."""
    
    deletion_id: UUID
    user_id: UUID
    status: str
    estimated_completion: str
    deleted_records_count: int = 0
    exceptions: List[str] = Field(default_factory=list)


class DataPortabilityRequest(BaseModel):
    """Data portability request."""
    
    user_id: UUID
    format: str = Field(default="json", pattern="^(json|xml|csv)$")
    data_categories: Optional[List[str]] = None


class DataPortabilityResponse(BaseModel):
    """Data portability response."""
    
    export_id: UUID
    user_id: UUID
    status: str
    download_url: Optional[str] = None
    expires_at: Optional[str] = None
    file_size_bytes: Optional[int] = None
    format: str
    record_count: int = 0


class ProcessingActivityRequest(BaseModel):
    """Register processing activity request (Article 30)."""
    
    activity_name: str = Field(..., min_length=1, max_length=200)
    purpose: str = Field(..., min_length=1, max_length=1000)
    legal_basis: str = Field(..., pattern="^(consent|contract|legal_obligation|vital_interests|public_task|legitimate_interests)$")
    data_categories: List[str]
    data_subjects: List[str]
    retention_period: str = Field(..., min_length=1, max_length=100)
    security_measures: Optional[List[str]] = None
    dpo_contact: Optional[EmailStr] = None
    third_parties: Optional[List[str]] = None
    
    @field_validator("legal_basis")
    @classmethod
    def validate_legal_basis(cls, v: str) -> str:
        allowed = {
            "consent", "contract", "legal_obligation",
            "vital_interests", "public_task", "legitimate_interests"
        }
        if v not in allowed:
            raise ValueError(f"legal_basis must be one of {allowed}")
        return v


class ProcessingActivityResponse(BaseModel):
    """Processing activity response."""
    
    activity_id: UUID
    activity_name: str
    purpose: str
    legal_basis: str
    status: str
    registered_at: str


# =============================================================================
# Consent Management Endpoints
# =============================================================================

@router.post(
    "/consent",
    response_model=ConsentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Record Consent",
    description="Record user consent for data processing. Rate limited to 10/min.",
)
async def record_consent(
    http_request: Request,
    request: RecordConsentRequest,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Record user consent for GDPR compliance."""
    await rate_limit_gdpr(http_request)
    
    audit_logger = get_audit_logger()
    
    repo = container.gdpr_consent_repository()
    consent_id = await repo.record_consent(
        user_id=request.user_id,
        consent_type=request.consent_type,
        consent_granted=request.consent_granted,
        consent_version=request.consent_version,
        ip_address=request.ip_address or http_request.client.host if http_request.client else None,
        user_agent=request.user_agent,
        metadata=request.metadata,
    )
    
    await audit_logger.log_security_event(
        event_type="GDPR_CONSENT_RECORDED",
        user_id=str(request.user_id),
        details={
            "consent_type": request.consent_type,
            "consent_granted": request.consent_granted,
            "consent_version": request.consent_version,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return ConsentResponse(
        consent_id=consent_id,
        user_id=request.user_id,
        consent_type=request.consent_type,
        consent_granted=request.consent_granted,
        consent_version=request.consent_version,
        recorded_at=datetime.now().isoformat(),
    )


@router.get(
    "/consent/{user_id}/{consent_type}",
    summary="Get Consent",
    description="Get user consent for specific type. Rate limited to 10/min.",
)
async def get_consent(
    http_request: Request,
    user_id: UUID,
    consent_type: str,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Get user consent for a specific type."""
    await rate_limit_gdpr(http_request)
    
    repo = container.gdpr_consent_repository()
    consent = await repo.get_user_consent(user_id, consent_type)
    return consent or {"has_consent": False, "user_id": user_id, "consent_type": consent_type}


@router.get(
    "/consent/{user_id}/history",
    summary="Get Consent History",
    description="Get consent history for user. Rate limited to 10/min.",
)
async def get_consent_history(
    http_request: Request,
    user_id: UUID,
    consent_type: Optional[str] = None,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Get consent history for user."""
    await rate_limit_gdpr(http_request)
    
    repo = container.gdpr_consent_repository()
    return await repo.get_consent_history(user_id, consent_type)


# =============================================================================
# Data Subject Request Endpoints
# =============================================================================

@router.post(
    "/data-requests",
    response_model=DataRequestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Data Request",
    description="Create GDPR data subject request (access, deletion, portability, etc.). Rate limited to 10/min.",
)
async def create_data_request(
    http_request: Request,
    request: CreateDataRequest,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Create GDPR data subject request."""
    await rate_limit_gdpr(http_request)
    
    audit_logger = get_audit_logger()
    
    repo = container.gdpr_data_request_repository()
    request_id = await repo.create_request(
        user_id=request.user_id,
        request_type=request.request_type,
        description=request.description,
        verification_method=request.verification_method,
    )
    
    # Calculate deadline (30 days from now per GDPR)
    deadline = datetime.now() + __import__('datetime').timedelta(days=30)
    
    await audit_logger.log_security_event(
        event_type="GDPR_DATA_REQUEST_CREATED",
        user_id=str(request.user_id),
        details={
            "request_id": str(request_id),
            "request_type": request.request_type,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return DataRequestResponse(
        request_id=request_id,
        user_id=request.user_id,
        request_type=request.request_type,
        status="pending",
        created_at=datetime.now().isoformat(),
        deadline_at=deadline.isoformat(),
    )


@router.get(
    "/data-requests/{request_id}",
    summary="Get Data Request",
    description="Get data request by ID. Rate limited to 10/min.",
)
async def get_data_request(
    http_request: Request,
    request_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Get data request by ID."""
    await rate_limit_gdpr(http_request)
    
    repo = container.gdpr_data_request_repository()
    result = await repo.get_request(request_id)
    
    if not result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Data request not found",
        )
    
    return result


@router.patch(
    "/data-requests/{request_id}/status",
    summary="Update Request Status",
    description="Update data request status. Rate limited to 10/min.",
)
async def update_request_status(
    http_request: Request,
    request_id: UUID,
    request: UpdateRequestStatusRequest,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Update data request status."""
    await rate_limit_gdpr(http_request)
    
    audit_logger = get_audit_logger()
    
    repo = container.gdpr_data_request_repository()
    updated = await repo.update_status(
        request_id,
        request.status,
        request.processed_by,
        request.notes,
    )
    
    await audit_logger.log_security_event(
        event_type="GDPR_REQUEST_STATUS_UPDATED",
        user_id=str(auth.user_id),
        details={
            "request_id": str(request_id),
            "new_status": request.status,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return {"updated": updated, "request_id": request_id, "status": request.status}


@router.get(
    "/data-requests",
    summary="List Data Requests",
    description="List data requests with filtering. Rate limited to 10/min.",
)
async def list_data_requests(
    http_request: Request,
    user_id: Optional[UUID] = None,
    status: Optional[str] = None,
    request_type: Optional[str] = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """List data requests."""
    await rate_limit_gdpr(http_request)
    
    repo = container.gdpr_data_request_repository()
    from ussd_ledger.domain.ports.repositories import Pagination
    pagination = Pagination(limit=limit, offset=offset)
    return await repo.list_requests(user_id, status, request_type, pagination)


@router.get(
    "/data-requests/overdue",
    summary="Get Overdue Requests",
    description="Get overdue data requests (past 30-day deadline). Rate limited to 10/min.",
)
async def get_overdue_requests(
    http_request: Request,
    days: int = Query(30, ge=1, le=90),
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Get overdue data requests."""
    await rate_limit_gdpr(http_request)
    
    repo = container.gdpr_data_request_repository()
    return await repo.get_overdue_requests(days)


# =============================================================================
# Right to Erasure Endpoints
# =============================================================================

@router.post(
    "/right-to-erasure",
    response_model=RightToErasureResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Right to Erasure",
    description="Request deletion of personal data (Article 17). Rate limited to 10/min.",
)
async def right_to_erasure(
    http_request: Request,
    request: RightToErasureRequest,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Process right to erasure request (GDPR Article 17).
    
    Deletes personal data subject to legal exceptions:
    - Legal obligations
    - Public interest
    - Legal claims
    """
    await rate_limit_gdpr(http_request)
    
    audit_logger = get_audit_logger()
    
    repo = container.gdpr_data_request_repository()
    
    # Create deletion request
    deletion_id = await repo.create_deletion_request(
        user_id=request.user_id,
        reason=request.reason,
        include_backups=request.include_backups,
        verification_documents=request.verification_documents,
    )
    
    # Calculate estimated completion (up to 30 days per GDPR)
    estimated_completion = datetime.now() + __import__('datetime').timedelta(days=30)
    
    await audit_logger.log_security_event(
        event_type="GDPR_RIGHT_TO_ERASURE_REQUESTED",
        user_id=str(request.user_id),
        details={
            "deletion_id": str(deletion_id),
            "reason": request.reason,
            "include_backups": request.include_backups,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    # Check for legal exceptions
    exceptions = await repo.check_deletion_exceptions(request.user_id)
    
    return RightToErasureResponse(
        deletion_id=deletion_id,
        user_id=request.user_id,
        status="pending",
        estimated_completion=estimated_completion.isoformat(),
        deleted_records_count=0,  # Will be updated after processing
        exceptions=exceptions,
    )


@router.get(
    "/right-to-erasure/{deletion_id}/status",
    summary="Get Erasure Status",
    description="Get status of right to erasure request. Rate limited to 10/min.",
)
async def get_erasure_status(
    http_request: Request,
    deletion_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Get status of right to erasure request."""
    await rate_limit_gdpr(http_request)
    
    repo = container.gdpr_data_request_repository()
    status_info = await repo.get_deletion_status(deletion_id)
    
    if not status_info:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Deletion request not found",
        )
    
    return status_info


# =============================================================================
# Data Portability Endpoints
# =============================================================================

@router.post(
    "/data-portability",
    response_model=DataPortabilityResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Data Portability Request",
    description="Request export of personal data (Article 20). Rate limited to 10/min.",
)
async def data_portability(
    http_request: Request,
    request: DataPortabilityRequest,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Process data portability request (GDPR Article 20).
    
    Exports personal data in structured, commonly used, machine-readable format.
    """
    await rate_limit_gdpr(http_request)
    
    audit_logger = get_audit_logger()
    
    repo = container.gdpr_data_request_repository()
    
    # Create export request
    export_id = await repo.create_export_request(
        user_id=request.user_id,
        format=request.format,
        data_categories=request.data_categories,
    )
    
    await audit_logger.log_security_event(
        event_type="GDPR_DATA_PORTABILITY_REQUESTED",
        user_id=str(request.user_id),
        details={
            "export_id": str(export_id),
            "format": request.format,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    # Calculate expiry (30 days for download)
    expires_at = datetime.now() + __import__('datetime').timedelta(days=30)
    
    return DataPortabilityResponse(
        export_id=export_id,
        user_id=request.user_id,
        status="processing",
        download_url=None,  # Will be populated when ready
        expires_at=expires_at.isoformat(),
        file_size_bytes=None,  # Will be populated when ready
        format=request.format,
        record_count=0,  # Will be updated when export is complete
    )


@router.get(
    "/data-portability/{export_id}/status",
    summary="Get Portability Status",
    description="Get status of data portability request. Rate limited to 10/min.",
)
async def get_portability_status(
    http_request: Request,
    export_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Get status of data portability request."""
    await rate_limit_gdpr(http_request)
    
    repo = container.gdpr_data_request_repository()
    status_info = await repo.get_export_status(export_id)
    
    if not status_info:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Export request not found",
        )
    
    return status_info


@router.get(
    "/data-portability/{export_id}/download",
    summary="Download Portable Data",
    description="Download exported personal data. Rate limited to 10/min.",
)
async def download_portable_data(
    http_request: Request,
    export_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Download exported personal data."""
    await rate_limit_gdpr(http_request)
    
    audit_logger = get_audit_logger()
    
    repo = container.gdpr_data_request_repository()
    download_info = await repo.get_download_info(export_id)
    
    if not download_info:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Export not found or expired",
        )
    
    if download_info.get("status") != "ready":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Export is not ready for download",
        )
    
    await audit_logger.log_security_event(
        event_type="GDPR_DATA_PORTABILITY_DOWNLOADED",
        user_id=str(auth.user_id),
        details={"export_id": str(export_id)},
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return download_info


# =============================================================================
# Processing Activities Endpoints (Article 30)
# =============================================================================

@router.get(
    "/processing-activities",
    summary="List Processing Activities",
    description="List data processing activities (Article 30). Rate limited to 10/min.",
)
async def list_processing_activities(
    http_request: Request,
    legal_basis: Optional[str] = None,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """List data processing activities."""
    await rate_limit_gdpr(http_request)
    
    repo = container.gdpr_processing_activity_repository()
    return await repo.list_activities(legal_basis)


@router.post(
    "/processing-activities",
    response_model=ProcessingActivityResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register Processing Activity",
    description="Register data processing activity (Article 30). Rate limited to 10/min.",
)
async def register_processing_activity(
    http_request: Request,
    request: ProcessingActivityRequest,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Register data processing activity (Article 30)."""
    await rate_limit_gdpr(http_request)
    
    audit_logger = get_audit_logger()
    
    repo = container.gdpr_processing_activity_repository()
    activity_id = await repo.register_activity(
        activity_name=request.activity_name,
        purpose=request.purpose,
        legal_basis=request.legal_basis,
        data_categories=request.data_categories,
        data_subjects=request.data_subjects,
        retention_period=request.retention_period,
        security_measures=request.security_measures,
        dpo_contact=request.dpo_contact,
        third_parties=request.third_parties,
    )
    
    await audit_logger.log_security_event(
        event_type="GDPR_PROCESSING_ACTIVITY_REGISTERED",
        user_id=str(auth.user_id),
        details={
            "activity_id": str(activity_id),
            "activity_name": request.activity_name,
            "legal_basis": request.legal_basis,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return ProcessingActivityResponse(
        activity_id=activity_id,
        activity_name=request.activity_name,
        purpose=request.purpose,
        legal_basis=request.legal_basis,
        status="active",
        registered_at=datetime.now().isoformat(),
    )


@router.get(
    "/processing-activities/{activity_id}",
    summary="Get Processing Activity",
    description="Get processing activity details. Rate limited to 10/min.",
)
async def get_processing_activity(
    http_request: Request,
    activity_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Get processing activity details."""
    await rate_limit_gdpr(http_request)
    
    repo = container.gdpr_processing_activity_repository()
    activity = await repo.get_activity(activity_id)
    
    if not activity:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Processing activity not found",
        )
    
    return activity


@router.put(
    "/processing-activities/{activity_id}",
    summary="Update Processing Activity",
    description="Update processing activity details. Rate limited to 10/min.",
)
async def update_processing_activity(
    http_request: Request,
    activity_id: UUID,
    request: ProcessingActivityRequest,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Update processing activity details."""
    await rate_limit_gdpr(http_request)
    
    audit_logger = get_audit_logger()
    
    repo = container.gdpr_processing_activity_repository()
    updated = await repo.update_activity(
        activity_id=activity_id,
        activity_name=request.activity_name,
        purpose=request.purpose,
        legal_basis=request.legal_basis,
        data_categories=request.data_categories,
        data_subjects=request.data_subjects,
        retention_period=request.retention_period,
        security_measures=request.security_measures,
        dpo_contact=request.dpo_contact,
        third_parties=request.third_parties,
    )
    
    await audit_logger.log_security_event(
        event_type="GDPR_PROCESSING_ACTIVITY_UPDATED",
        user_id=str(auth.user_id),
        details={"activity_id": str(activity_id)},
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return {"updated": updated, "activity_id": activity_id}
