"""SOX compliance API routes.

Provides endpoints for:
- SOX control documentation
- Control testing
- Test evidence upload
- Test results tracking

Rate limited to 10 requests per minute.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field, field_validator

from ussd_ledger.domain.ports.auth import AuthContext
from ussd_ledger.infrastructure.observability.audit_logger import get_audit_logger
from ussd_ledger.interfaces.api.dependencies import get_auth_context, get_container
from ussd_ledger.interfaces.api.middleware.rate_limit import get_default_limiter

router = APIRouter(tags=["SOX Compliance"])

# Rate limiter for SOX endpoints (10 requests per minute)
_sox_limiter = get_default_limiter()


async def rate_limit_sox(request: Request):
    """Rate limiting dependency for SOX endpoints (10/min)."""
    allowed, headers = await _sox_limiter.is_allowed(
        request,
        custom_key=f"sox:{request.client.host if request.client else 'unknown'}"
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

class CreateControlRequest(BaseModel):
    """Create SOX control request."""
    
    control_id: str = Field(..., min_length=1, max_length=50)
    control_name: str = Field(..., min_length=1, max_length=200)
    control_description: str = Field(..., min_length=1, max_length=2000)
    control_type: str = Field(..., pattern="^(preventive|detective|corrective|compensating)$")
    risk_category: str = Field(..., min_length=1, max_length=100)
    process_owner: UUID
    frequency: str = Field(..., pattern="^(daily|weekly|monthly|quarterly|annually|continuous)$")
    automation_status: str = Field(default="manual", pattern="^(manual|semi_automated|automated)$")
    key_control: bool = False
    
    @field_validator("control_type")
    @classmethod
    def validate_control_type(cls, v: str) -> str:
        allowed = {"preventive", "detective", "corrective", "compensating"}
        if v not in allowed:
            raise ValueError(f"control_type must be one of {allowed}")
        return v
    
    @field_validator("frequency")
    @classmethod
    def validate_frequency(cls, v: str) -> str:
        allowed = {"daily", "weekly", "monthly", "quarterly", "annually", "continuous"}
        if v not in allowed:
            raise ValueError(f"frequency must be one of {allowed}")
        return v


class ControlResponse(BaseModel):
    """SOX control response."""
    
    internal_id: UUID
    control_id: str
    control_name: str
    control_type: str
    risk_category: str
    automation_status: str
    is_active: bool
    created_at: str


class CreateControlTestRequest(BaseModel):
    """Create control test request."""
    
    control_id: UUID
    test_period: str = Field(..., min_length=1, max_length=20)
    test_description: str = Field(..., min_length=1, max_length=1000)
    tester: UUID
    sample_size: int = Field(..., ge=1, le=1000)
    test_procedure: str = Field(..., min_length=1, max_length=2000)
    expected_result: str = Field(..., min_length=1, max_length=1000)


class ControlTestResponse(BaseModel):
    """Control test response."""
    
    test_id: UUID
    control_id: UUID
    test_period: str
    tester: UUID
    sample_size: int
    status: str
    created_at: str


class RecordTestResultRequest(BaseModel):
    """Record test result request."""
    
    result: str = Field(..., pattern="^(passed|failed|exception|deferred)$")
    deficiencies_found: Optional[str] = Field(None, max_length=2000)
    remediation_plan: Optional[str] = Field(None, max_length=2000)
    sample_tested: int = Field(..., ge=0)
    exceptions_count: int = Field(default=0, ge=0)
    
    @field_validator("result")
    @classmethod
    def validate_result(cls, v: str) -> str:
        allowed = {"passed", "failed", "exception", "deferred"}
        if v not in allowed:
            raise ValueError(f"result must be one of {allowed}")
        return v


class TestResultResponse(BaseModel):
    """Test result response."""
    
    test_id: UUID
    result: str
    deficiencies_found: Optional[str]
    remediation_plan: Optional[str]
    recorded_at: str
    recorded_by: UUID


class StoreEvidenceRequest(BaseModel):
    """Store SOX evidence request."""
    
    test_id: UUID
    evidence_type: str = Field(..., min_length=1, max_length=50)
    evidence_description: str = Field(..., min_length=1, max_length=1000)
    file_path: Optional[str] = Field(None, max_length=500)
    file_hash: Optional[str] = Field(None, max_length=128)
    file_size_bytes: Optional[int] = Field(None, ge=0)
    metadata: Optional[Dict[str, Any]] = None


class EvidenceResponse(BaseModel):
    """Evidence response."""
    
    evidence_id: UUID
    test_id: UUID
    evidence_type: str
    file_hash: Optional[str]
    stored_at: str
    stored_by: UUID


class TestSummaryResponse(BaseModel):
    """Test summary for period response."""
    
    test_period: str
    total_controls: int
    tests_completed: int
    tests_passed: int
    tests_failed: int
    tests_exceptions: int
    overall_effectiveness: str
    completed_at: Optional[str] = None


# =============================================================================
# SOX Control Endpoints
# =============================================================================

@router.post(
    "/controls",
    response_model=ControlResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create SOX Control",
    description="Create a new SOX control. Rate limited to 10/min.",
)
async def create_control(
    http_request: Request,
    request: CreateControlRequest,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Create SOX control."""
    await rate_limit_sox(http_request)
    
    audit_logger = get_audit_logger()
    
    repo = container.sox_control_repository()
    internal_id = await repo.create_control(
        control_id=request.control_id,
        control_name=request.control_name,
        control_description=request.control_description,
        control_type=request.control_type,
        risk_category=request.risk_category,
        process_owner=request.process_owner,
        frequency=request.frequency,
        automation_status=request.automation_status,
        key_control=request.key_control,
    )
    
    await audit_logger.log_security_event(
        event_type="SOX_CONTROL_CREATED",
        user_id=str(auth.user_id),
        details={
            "control_id": request.control_id,
            "control_name": request.control_name,
            "control_type": request.control_type,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return ControlResponse(
        internal_id=internal_id,
        control_id=request.control_id,
        control_name=request.control_name,
        control_type=request.control_type,
        risk_category=request.risk_category,
        automation_status=request.automation_status,
        is_active=True,
        created_at=datetime.now().isoformat(),
    )


@router.get(
    "/controls/{control_id}",
    response_model=ControlResponse,
    summary="Get SOX Control",
    description="Get SOX control by ID. Rate limited to 10/min.",
)
async def get_control(
    http_request: Request,
    control_id: str,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Get SOX control."""
    await rate_limit_sox(http_request)
    
    repo = container.sox_control_repository()
    # Try UUID first, then external ID
    try:
        control_uuid = UUID(control_id)
        control = await repo.get_control(control_uuid)
    except ValueError:
        control = await repo.get_control_by_external_id(control_id)
    
    if not control:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Control not found",
        )
    
    return ControlResponse(
        internal_id=control["internal_id"],
        control_id=control["control_id"],
        control_name=control["control_name"],
        control_type=control["control_type"],
        risk_category=control["risk_category"],
        automation_status=control["automation_status"],
        is_active=control.get("is_active", True),
        created_at=control["created_at"].isoformat() if control.get("created_at") else "",
    )


@router.get(
    "/controls",
    summary="List SOX Controls",
    description="List SOX controls with filtering. Rate limited to 10/min.",
)
async def list_controls(
    http_request: Request,
    risk_category: Optional[str] = None,
    control_type: Optional[str] = None,
    is_active: bool = True,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """List SOX controls."""
    await rate_limit_sox(http_request)
    
    repo = container.sox_control_repository()
    controls = await repo.list_controls(risk_category, control_type, is_active)
    return controls


@router.put(
    "/controls/{control_id}",
    summary="Update SOX Control",
    description="Update SOX control details. Rate limited to 10/min.",
)
async def update_control(
    http_request: Request,
    control_id: UUID,
    request: CreateControlRequest,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Update SOX control."""
    await rate_limit_sox(http_request)
    
    audit_logger = get_audit_logger()
    
    repo = container.sox_control_repository()
    updated = await repo.update_control(
        control_id=control_id,
        control_name=request.control_name,
        control_description=request.control_description,
        control_type=request.control_type,
        risk_category=request.risk_category,
        process_owner=request.process_owner,
        frequency=request.frequency,
        automation_status=request.automation_status,
        key_control=request.key_control,
    )
    
    await audit_logger.log_security_event(
        event_type="SOX_CONTROL_UPDATED",
        user_id=str(auth.user_id),
        details={"control_id": str(control_id)},
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return {"updated": updated, "control_id": str(control_id)}


# =============================================================================
# Control Test Endpoints
# =============================================================================

@router.post(
    "/controls/{control_id}/tests",
    response_model=ControlTestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Control Test",
    description="Create control test. Rate limited to 10/min.",
)
async def create_control_test(
    http_request: Request,
    control_id: UUID,
    request: CreateControlTestRequest,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Create control test."""
    await rate_limit_sox(http_request)
    
    audit_logger = get_audit_logger()
    
    repo = container.sox_test_repository()
    test_id = await repo.create_test(
        control_id=control_id,
        test_period=request.test_period,
        test_description=request.test_description,
        tester=request.tester,
        sample_size=request.sample_size,
        test_procedure=request.test_procedure,
        expected_result=request.expected_result,
    )
    
    await audit_logger.log_security_event(
        event_type="SOX_TEST_CREATED",
        user_id=str(auth.user_id),
        details={
            "test_id": str(test_id),
            "control_id": str(control_id),
            "test_period": request.test_period,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return ControlTestResponse(
        test_id=test_id,
        control_id=control_id,
        test_period=request.test_period,
        tester=request.tester,
        sample_size=request.sample_size,
        status="pending",
        created_at=datetime.now().isoformat(),
    )


@router.post(
    "/tests/{test_id}/result",
    response_model=TestResultResponse,
    summary="Record Test Result",
    description="Record test result. Rate limited to 10/min.",
)
async def record_test_result(
    http_request: Request,
    test_id: UUID,
    request: RecordTestResultRequest,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Record test result."""
    await rate_limit_sox(http_request)
    
    audit_logger = get_audit_logger()
    
    repo = container.sox_test_repository()
    recorded = await repo.record_result(
        test_id=test_id,
        result=request.result,
        deficiencies_found=request.deficiencies_found,
        remediation_plan=request.remediation_plan,
        sample_tested=request.sample_tested,
        exceptions_count=request.exceptions_count,
        recorded_by=auth.user_id,
    )
    
    await audit_logger.log_security_event(
        event_type="SOX_TEST_RESULT_RECORDED",
        user_id=str(auth.user_id),
        details={
            "test_id": str(test_id),
            "result": request.result,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return TestResultResponse(
        test_id=test_id,
        result=request.result,
        deficiencies_found=request.deficiencies_found,
        remediation_plan=request.remediation_plan,
        recorded_at=datetime.now().isoformat(),
        recorded_by=auth.user_id,
    )


@router.get(
    "/tests/{test_id}",
    summary="Get Test Details",
    description="Get test details by ID. Rate limited to 10/min.",
)
async def get_test(
    http_request: Request,
    test_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Get test details."""
    await rate_limit_sox(http_request)
    
    repo = container.sox_test_repository()
    test = await repo.get_test(test_id)
    
    if not test:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Test not found",
        )
    
    return test


@router.get(
    "/tests/summary/{test_period}",
    response_model=TestSummaryResponse,
    summary="Get Test Summary",
    description="Get test summary for period. Rate limited to 10/min.",
)
async def get_test_summary(
    http_request: Request,
    test_period: str,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Get test summary for period."""
    await rate_limit_sox(http_request)
    
    repo = container.sox_test_repository()
    summary = await repo.get_test_summary(test_period)
    
    return TestSummaryResponse(
        test_period=test_period,
        total_controls=summary.get("total_controls", 0),
        tests_completed=summary.get("tests_completed", 0),
        tests_passed=summary.get("tests_passed", 0),
        tests_failed=summary.get("tests_failed", 0),
        tests_exceptions=summary.get("tests_exceptions", 0),
        overall_effectiveness=summary.get("overall_effectiveness", "unknown"),
        completed_at=summary.get("completed_at"),
    )


# =============================================================================
# Evidence Endpoints
# =============================================================================

@router.post(
    "/tests/{test_id}/evidence",
    response_model=EvidenceResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Store Test Evidence",
    description="Store SOX test evidence. Rate limited to 10/min.",
)
async def store_evidence(
    http_request: Request,
    test_id: UUID,
    request: StoreEvidenceRequest,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Store SOX evidence."""
    await rate_limit_sox(http_request)
    
    audit_logger = get_audit_logger()
    
    repo = container.sox_evidence_repository()
    evidence_id = await repo.store_evidence(
        test_id=test_id,
        evidence_type=request.evidence_type,
        evidence_description=request.evidence_description,
        file_path=request.file_path,
        file_hash=request.file_hash,
        file_size_bytes=request.file_size_bytes,
        metadata=request.metadata,
        stored_by=auth.user_id,
    )
    
    await audit_logger.log_security_event(
        event_type="SOX_EVIDENCE_STORED",
        user_id=str(auth.user_id),
        details={
            "evidence_id": str(evidence_id),
            "test_id": str(test_id),
            "evidence_type": request.evidence_type,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return EvidenceResponse(
        evidence_id=evidence_id,
        test_id=test_id,
        evidence_type=request.evidence_type,
        file_hash=request.file_hash,
        stored_at=datetime.now().isoformat(),
        stored_by=auth.user_id,
    )


@router.get(
    "/evidence/{evidence_id}",
    summary="Get Evidence",
    description="Get evidence by ID. Rate limited to 10/min.",
)
async def get_evidence(
    http_request: Request,
    evidence_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """Get evidence by ID."""
    await rate_limit_sox(http_request)
    
    repo = container.sox_evidence_repository()
    evidence = await repo.get_evidence(evidence_id)
    
    if not evidence:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence not found",
        )
    
    return evidence


@router.get(
    "/tests/{test_id}/evidence",
    summary="List Test Evidence",
    description="List all evidence for a test. Rate limited to 10/min.",
)
async def list_test_evidence(
    http_request: Request,
    test_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container=Depends(get_container),
):
    """List all evidence for a test."""
    await rate_limit_sox(http_request)
    
    repo = container.sox_evidence_repository()
    evidence_list = await repo.list_evidence_for_test(test_id)
    return evidence_list
