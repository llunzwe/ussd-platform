"""Compliance API routes - KYC and AML.

Provides endpoints for:
- KYC (Know Your Customer) verification
- AML (Anti-Money Laundering) monitoring
- Sanctions screening
- Risk scoring
"""

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field, field_validator

try:
    from ussd_ledger.infrastructure.persistence.postgresql.compliance_repositories import (
        PostgresqlAmlAlertRepository,
        PostgresqlKycVerificationRepository,
        PostgresqlSanctionsScreeningRepository,
    )
    HAS_COMPLIANCE_REPOS = True
except ImportError:
    HAS_COMPLIANCE_REPOS = False
    PostgresqlAmlAlertRepository = None
    PostgresqlKycVerificationRepository = None
    PostgresqlSanctionsScreeningRepository = None

from ussd_ledger.infrastructure.observability.audit_logger import get_audit_logger
from ussd_ledger.infrastructure.security.auth import TokenPayload
from ussd_ledger.interfaces.api.dependencies import Container, get_container
from ussd_ledger.interfaces.api.middleware.auth import RequireAuth
from ussd_ledger.interfaces.api.middleware.rate_limit import get_default_limiter

router = APIRouter(tags=["Compliance"])

# Rate limiter for compliance endpoints
_compliance_limiter = get_default_limiter()


async def rate_limit_compliance(request: Request):
    """Rate limiting dependency for compliance endpoints (10/min)."""
    allowed, headers = await _compliance_limiter.is_allowed(
        request, 
        custom_key=f"compliance:{request.client.host if request.client else 'unknown'}"
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
            headers={"Retry-After": "60"},
        )


# =============================================================================
# KYC Models
# =============================================================================

class KycDocument(BaseModel):
    """KYC document."""
    
    document_type: str
    document_number: str
    issuing_country: str
    expiry_date: Optional[str] = None


class CreateKycRequest(BaseModel):
    """Create KYC verification request."""
    
    account_id: UUID
    first_name: str
    last_name: str
    date_of_birth: Optional[str] = None
    address: Optional[str] = None
    documents: List[KycDocument] = Field(default_factory=list)


class KycResponse(BaseModel):
    """KYC verification response."""
    
    verification_id: UUID
    account_id: UUID
    status: str
    first_name: str
    last_name: str
    verification_level: int
    verified_at: Optional[str]
    expires_at: Optional[str]


class KycDetailResponse(KycResponse):
    """KYC detail response."""
    
    documents: List[KycDocument]
    verification_notes: Optional[str]
    verified_by: Optional[str]


class UpdateKycStatusRequest(BaseModel):
    """Update KYC status request."""
    
    status: str = Field(..., pattern="^(pending|in_review|verified|rejected|expired)$")
    verification_level: Optional[int] = Field(None, ge=0, le=5)
    notes: Optional[str] = None


# =============================================================================
# AML Models
# =============================================================================

class CreateAmlAlertRequest(BaseModel):
    """Create AML alert request."""
    
    account_id: UUID
    alert_type: str = Field(..., min_length=1, max_length=50)
    risk_score: int = Field(..., ge=0, le=100)
    transaction_id: Optional[UUID] = None
    details: Optional[Dict[str, Any]] = None


# =============================================================================
# Sanctions Screening Models
# =============================================================================

class SanctionsScreeningRequest(BaseModel):
    """Sanctions screening request."""
    
    entity_type: str = Field(..., pattern="^(individual|entity|vessel)$")
    name: str = Field(..., min_length=1, max_length=255)
    date_of_birth: Optional[str] = None
    nationality: Optional[str] = None
    identification_number: Optional[str] = None
    address: Optional[str] = None


class SanctionsScreeningResult(BaseModel):
    """Sanctions screening result."""
    
    screening_id: UUID
    entity_name: str
    match_status: str
    match_score: float = Field(..., ge=0, le=1)
    list_sources: List[str]
    flagged_at: Optional[str] = None
    reviewed_by: Optional[str] = None
    review_status: str


# =============================================================================
# Risk Scoring Models
# =============================================================================

class RiskFactor(BaseModel):
    """Risk factor component."""
    
    factor_type: str
    weight: float = Field(..., ge=0, le=1)
    score: int = Field(..., ge=0, le=100)
    description: str


class RiskAssessmentRequest(BaseModel):
    """Risk assessment request."""
    
    account_id: UUID
    assessment_type: str = Field(..., pattern="^(initial|periodic|triggered|enhanced)$")
    trigger_event: Optional[str] = None
    notes: Optional[str] = None


class RiskAssessmentResponse(BaseModel):
    """Risk assessment response."""
    
    assessment_id: UUID
    account_id: UUID
    overall_risk_score: int = Field(..., ge=0, le=100)
    risk_level: str  # low, medium, high, critical
    risk_factors: List[RiskFactor]
    recommended_actions: List[str]
    assessed_at: str
    assessed_by: str
    next_review_date: str


class AmlAlertResponse(BaseModel):
    """AML alert response."""
    
    alert_id: UUID
    account_id: UUID
    alert_type: str
    risk_score: int
    status: str
    created_at: str
    resolved_at: Optional[str]


class AmlAlertDetailResponse(AmlAlertResponse):
    """AML alert detail response."""
    
    transaction_id: Optional[UUID]
    details: Optional[Dict[str, Any]]
    resolution_notes: Optional[str]
    resolved_by: Optional[str]


class UpdateAmlAlertRequest(BaseModel):
    """Update AML alert request."""
    
    status: str = Field(..., pattern="^(open|under_review|resolved|false_positive)$")
    resolution_notes: Optional[str] = None


# =============================================================================
# Dependency Injection
# =============================================================================

def get_kyc_repo(
    container: Container = Depends(get_container),
) -> PostgresqlKycVerificationRepository:
    """Get KYC repository."""
    if not HAS_COMPLIANCE_REPOS or not PostgresqlKycVerificationRepository:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Compliance service not available",
        )
    if not container.db_pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database not initialized",
        )
    return PostgresqlKycVerificationRepository(container.db_pool)


def get_aml_repo(
    container: Container = Depends(get_container),
) -> PostgresqlAmlAlertRepository:
    """Get AML repository."""
    if not HAS_COMPLIANCE_REPOS or not PostgresqlAmlAlertRepository:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Compliance service not available",
        )
    if not container.db_pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database not initialized",
        )
    return PostgresqlAmlAlertRepository(container.db_pool)


def get_sanctions_repo(
    container: Container = Depends(get_container),
) -> PostgresqlSanctionsScreeningRepository:
    """Get sanctions screening repository."""
    if not HAS_COMPLIANCE_REPOS or not PostgresqlSanctionsScreeningRepository:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Sanctions screening service not available",
        )
    if not container.db_pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database not initialized",
        )
    return PostgresqlSanctionsScreeningRepository(container.db_pool)


# =============================================================================
# KYC Endpoints
# =============================================================================

@router.post(
    "/kyc",
    response_model=KycResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Submit KYC",
    description="Submit KYC verification request. Rate limited to 10/min.",
)
async def submit_kyc(
    http_request: Request,
    request: CreateKycRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlKycVerificationRepository = Depends(get_kyc_repo),
):
    await rate_limit_compliance(http_request)
    """Submit a new KYC verification request."""
    audit_logger = get_audit_logger()
    
    verification_id = await repo.create_verification(
        account_id=request.account_id,
        first_name=request.first_name,
        last_name=request.last_name,
        date_of_birth=request.date_of_birth,
        address=request.address,
        documents=[doc.model_dump() for doc in request.documents],
    )
    
    await audit_logger.log_security_event(
        event_type="KYC_SUBMITTED",
        user_id=str(token_payload.user_id),
        application_id=str(token_payload.application_id),
        details={"account_id": str(request.account_id), "verification_id": str(verification_id)},
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return KycResponse(
        verification_id=verification_id,
        account_id=request.account_id,
        status="pending",
        first_name=request.first_name,
        last_name=request.last_name,
        verification_level=0,
        verified_at=None,
        expires_at=None,
    )


@router.get(
    "/kyc",
    response_model=List[KycResponse],
    summary="List KYC Verifications",
    description="List KYC verifications for an account",
)
async def list_kyc(
    account_id: UUID,
    status: Optional[str] = None,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlKycVerificationRepository = Depends(get_kyc_repo),
):
    """List KYC verifications for an account."""
    verifications = await repo.list_by_account(account_id, status)
    
    return [
        KycResponse(
            verification_id=v["verification_id"],
            account_id=v["account_id"],
            status=v["status"],
            first_name=v["first_name"],
            last_name=v["last_name"],
            verification_level=v.get("verification_level", 0),
            verified_at=v["verified_at"].isoformat() if v.get("verified_at") else None,
            expires_at=v["expires_at"].isoformat() if v.get("expires_at") else None,
        )
        for v in verifications
    ]


@router.get(
    "/kyc/{verification_id}",
    response_model=KycDetailResponse,
    summary="Get KYC Details",
    description="Get KYC verification details",
)
async def get_kyc(
    verification_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlKycVerificationRepository = Depends(get_kyc_repo),
):
    """Get KYC verification details."""
    kyc = await repo.get_by_id(verification_id)
    
    if not kyc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="KYC verification not found",
        )
    
    documents = [
        KycDocument(**doc) for doc in kyc.get("documents", [])
    ]
    
    return KycDetailResponse(
        verification_id=kyc["verification_id"],
        account_id=kyc["account_id"],
        status=kyc["status"],
        first_name=kyc["first_name"],
        last_name=kyc["last_name"],
        verification_level=kyc.get("verification_level", 0),
        verified_at=kyc["verified_at"].isoformat() if kyc.get("verified_at") else None,
        expires_at=kyc["expires_at"].isoformat() if kyc.get("expires_at") else None,
        documents=documents,
        verification_notes=kyc.get("verification_notes"),
        verified_by=kyc.get("verified_by"),
    )


@router.patch(
    "/kyc/{verification_id}",
    response_model=KycResponse,
    summary="Update KYC Status",
    description="Update KYC verification status (admin only). Rate limited to 10/min.",
)
async def update_kyc_status(
    http_request: Request,
    verification_id: UUID,
    request: UpdateKycStatusRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlKycVerificationRepository = Depends(get_kyc_repo),
):
    await rate_limit_compliance(http_request)
    """Update KYC verification status."""
    audit_logger = get_audit_logger()
    
    await repo.update_status(
        verification_id=verification_id,
        status=request.status,
        verification_level=request.verification_level,
        notes=request.notes,
        verified_by=str(token_payload.user_id),
    )
    
    await audit_logger.log_security_event(
        event_type="KYC_STATUS_UPDATED",
        user_id=str(token_payload.user_id),
        application_id=str(token_payload.application_id),
        details={
            "verification_id": str(verification_id),
            "new_status": request.status,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    kyc = await repo.get_by_id(verification_id)
    
    return KycResponse(
        verification_id=kyc["verification_id"],
        account_id=kyc["account_id"],
        status=kyc["status"],
        first_name=kyc["first_name"],
        last_name=kyc["last_name"],
        verification_level=kyc.get("verification_level", 0),
        verified_at=kyc["verified_at"].isoformat() if kyc.get("verified_at") else None,
        expires_at=kyc["expires_at"].isoformat() if kyc.get("expires_at") else None,
    )


@router.get(
    "/kyc/account/{account_id}/status",
    summary="Check KYC Status",
    description="Check KYC verification status for an account",
)
async def check_kyc_status(
    account_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlKycVerificationRepository = Depends(get_kyc_repo),
):
    """Check KYC status for an account."""
    status_result = await repo.get_account_kyc_status(account_id)
    
    return {
        "account_id": account_id,
        "kyc_status": status_result["status"],
        "verification_level": status_result.get("level", 0),
        "is_verified": status_result["status"] == "verified",
        "expires_at": status_result.get("expires_at"),
    }


# =============================================================================
# AML Endpoints
# =============================================================================

@router.post(
    "/aml/alerts",
    response_model=AmlAlertResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create AML Alert",
    description="Create AML alert for suspicious activity. Rate limited to 10/min.",
)
async def create_aml_alert(
    http_request: Request,
    request: CreateAmlAlertRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlAmlAlertRepository = Depends(get_aml_repo),
):
    await rate_limit_compliance(http_request)
    """Create an AML alert."""
    audit_logger = get_audit_logger()
    
    alert_id = await repo.create_alert(
        account_id=request.account_id,
        alert_type=request.alert_type,
        risk_score=request.risk_score,
        transaction_id=request.transaction_id,
        details=request.details,
    )
    
    await audit_logger.log_security_event(
        event_type="AML_ALERT_CREATED",
        user_id=str(token_payload.user_id),
        application_id=str(token_payload.application_id),
        details={
            "alert_id": str(alert_id),
            "account_id": str(request.account_id),
            "alert_type": request.alert_type,
            "risk_score": request.risk_score,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return AmlAlertResponse(
        alert_id=alert_id,
        account_id=request.account_id,
        alert_type=request.alert_type,
        risk_score=request.risk_score,
        status="open",
        created_at=datetime.now().isoformat(),
        resolved_at=None,
    )


@router.get(
    "/aml/alerts",
    response_model=List[AmlAlertResponse],
    summary="List AML Alerts",
    description="List AML alerts with filtering",
)
async def list_aml_alerts(
    account_id: Optional[UUID] = None,
    status: Optional[str] = None,
    min_risk_score: int = Query(0, ge=0, le=100),
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlAmlAlertRepository = Depends(get_aml_repo),
):
    """List AML alerts."""
    alerts = await repo.list_alerts(
        account_id=account_id,
        status=status,
        min_risk_score=min_risk_score,
    )
    
    return [
        AmlAlertResponse(
            alert_id=a["alert_id"],
            account_id=a["account_id"],
            alert_type=a["alert_type"],
            risk_score=a["risk_score"],
            status=a["status"],
            created_at=a["created_at"].isoformat() if a.get("created_at") else "",
            resolved_at=a["resolved_at"].isoformat() if a.get("resolved_at") else None,
        )
        for a in alerts
    ]


@router.get(
    "/aml/alerts/{alert_id}",
    response_model=AmlAlertDetailResponse,
    summary="Get AML Alert",
    description="Get AML alert details",
)
async def get_aml_alert(
    alert_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlAmlAlertRepository = Depends(get_aml_repo),
):
    """Get AML alert details."""
    alert = await repo.get_by_id(alert_id)
    
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="AML alert not found",
        )
    
    return AmlAlertDetailResponse(
        alert_id=alert["alert_id"],
        account_id=alert["account_id"],
        alert_type=alert["alert_type"],
        risk_score=alert["risk_score"],
        status=alert["status"],
        created_at=alert["created_at"].isoformat() if alert.get("created_at") else "",
        resolved_at=alert["resolved_at"].isoformat() if alert.get("resolved_at") else None,
        transaction_id=alert.get("transaction_id"),
        details=alert.get("details"),
        resolution_notes=alert.get("resolution_notes"),
        resolved_by=alert.get("resolved_by"),
    )


@router.patch(
    "/aml/alerts/{alert_id}",
    response_model=AmlAlertResponse,
    summary="Update AML Alert",
    description="Update AML alert status",
)
async def update_aml_alert(
    alert_id: UUID,
    request: UpdateAmlAlertRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlAmlAlertRepository = Depends(get_aml_repo),
):
    """Update AML alert status."""
    await repo.update_status(
        alert_id=alert_id,
        status=request.status,
        resolution_notes=request.resolution_notes,
        resolved_by=str(token_payload.user_id),
    )
    
    alert = await repo.get_by_id(alert_id)
    
    return AmlAlertResponse(
        alert_id=alert["alert_id"],
        account_id=alert["account_id"],
        alert_type=alert["alert_type"],
        risk_score=alert["risk_score"],
        status=alert["status"],
        created_at=alert["created_at"].isoformat() if alert.get("created_at") else "",
        resolved_at=alert["resolved_at"].isoformat() if alert.get("resolved_at") else None,
    )


@router.get(
    "/aml/account/{account_id}/risk-score",
    summary="Get Risk Score",
    description="Get AML risk score for an account. Rate limited to 10/min.",
)
async def get_account_risk_score(
    http_request: Request,
    account_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlAmlAlertRepository = Depends(get_aml_repo),
):
    """Get AML risk score for an account."""
    await rate_limit_compliance(http_request)
    
    risk_score = await repo.calculate_risk_score(account_id)
    
    return {
        "account_id": account_id,
        "risk_score": risk_score,
        "risk_level": "high" if risk_score >= 70 else "medium" if risk_score >= 40 else "low",
    }


# =============================================================================
# Sanctions Screening Endpoints
# =============================================================================

@router.post(
    "/sanctions/screen",
    response_model=SanctionsScreeningResult,
    status_code=status.HTTP_201_CREATED,
    summary="Screen Against Sanctions",
    description="Screen entity against sanctions lists. Rate limited to 10/min.",
)
async def screen_sanctions(
    http_request: Request,
    request: SanctionsScreeningRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlSanctionsScreeningRepository = Depends(get_sanctions_repo),
):
    """Screen an entity against sanctions lists (OFAC, UN, EU, etc.)."""
    await rate_limit_compliance(http_request)
    
    audit_logger = get_audit_logger()
    
    screening_id = await repo.create_screening(
        entity_type=request.entity_type,
        name=request.name,
        date_of_birth=request.date_of_birth,
        nationality=request.nationality,
        identification_number=request.identification_number,
        address=request.address,
        screened_by=str(token_payload.user_id),
    )
    
    # Perform screening against lists
    result = await repo.perform_screening(screening_id)
    
    await audit_logger.log_security_event(
        event_type="SANCTIONS_SCREENING",
        user_id=str(token_payload.user_id),
        application_id=str(token_payload.application_id),
        details={
            "screening_id": str(screening_id),
            "entity_type": request.entity_type,
            "name": request.name,
            "match_status": result["match_status"],
            "match_score": result["match_score"],
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return SanctionsScreeningResult(
        screening_id=screening_id,
        entity_name=request.name,
        match_status=result["match_status"],
        match_score=result["match_score"],
        list_sources=result["list_sources"],
        flagged_at=result.get("flagged_at"),
        reviewed_by=result.get("reviewed_by"),
        review_status=result["review_status"],
    )


@router.get(
    "/sanctions/screenings",
    response_model=List[SanctionsScreeningResult],
    summary="List Sanctions Screenings",
    description="List sanctions screenings with filtering. Rate limited to 10/min.",
)
async def list_sanctions_screenings(
    http_request: Request,
    entity_name: Optional[str] = None,
    match_status: Optional[str] = None,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlSanctionsScreeningRepository = Depends(get_sanctions_repo),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    """List sanctions screenings with optional filtering."""
    await rate_limit_compliance(http_request)
    
    screenings = await repo.list_screenings(
        entity_name=entity_name,
        match_status=match_status,
        limit=limit,
        offset=offset,
    )
    
    return [
        SanctionsScreeningResult(
            screening_id=s["screening_id"],
            entity_name=s["entity_name"],
            match_status=s["match_status"],
            match_score=s["match_score"],
            list_sources=s.get("list_sources", []),
            flagged_at=s.get("flagged_at"),
            reviewed_by=s.get("reviewed_by"),
            review_status=s["review_status"],
        )
        for s in screenings
    ]


@router.patch(
    "/sanctions/screenings/{screening_id}/review",
    summary="Review Sanctions Screening",
    description="Update sanctions screening review status. Rate limited to 10/min.",
)
async def review_sanctions_screening(
    http_request: Request,
    screening_id: UUID,
    review_status: str = Query(..., pattern="^(cleared|confirmed|false_positive|under_review)$"),
    review_notes: Optional[str] = None,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlSanctionsScreeningRepository = Depends(get_sanctions_repo),
):
    """Review and update sanctions screening result."""
    await rate_limit_compliance(http_request)
    
    audit_logger = get_audit_logger()
    
    await repo.update_review(
        screening_id=screening_id,
        review_status=review_status,
        review_notes=review_notes,
        reviewed_by=str(token_payload.user_id),
    )
    
    await audit_logger.log_security_event(
        event_type="SANCTIONS_REVIEW",
        user_id=str(token_payload.user_id),
        application_id=str(token_payload.application_id),
        details={
            "screening_id": str(screening_id),
            "review_status": review_status,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    return {"screening_id": screening_id, "review_status": review_status, "reviewed": True}


# =============================================================================
# Risk Assessment Endpoints
# =============================================================================

@router.post(
    "/risk/assess",
    response_model=RiskAssessmentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Risk Assessment",
    description="Create comprehensive risk assessment for account. Rate limited to 10/min.",
)
async def create_risk_assessment(
    http_request: Request,
    request: RiskAssessmentRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """Create comprehensive risk assessment for an account."""
    await rate_limit_compliance(http_request)
    
    audit_logger = get_audit_logger()
    
    # Use AML repository for risk calculation
    aml_repo = get_aml_repo(container)
    
    # Calculate risk components
    risk_factors = []
    
    # Transaction pattern risk
    tx_risk_score = await aml_repo.calculate_transaction_risk(request.account_id)
    risk_factors.append(RiskFactor(
        factor_type="transaction_patterns",
        weight=0.3,
        score=tx_risk_score,
        description="Risk based on transaction velocity, amount patterns, and frequency",
    ))
    
    # Geographic risk
    geo_risk_score = await aml_repo.calculate_geographic_risk(request.account_id)
    risk_factors.append(RiskFactor(
        factor_type="geographic",
        weight=0.2,
        score=geo_risk_score,
        description="Risk based on transaction origins and destinations",
    ))
    
    # Customer behavior risk
    behavior_risk_score = await aml_repo.calculate_behavior_risk(request.account_id)
    risk_factors.append(RiskFactor(
        factor_type="customer_behavior",
        weight=0.25,
        score=behavior_risk_score,
        description="Risk based on account age, KYC level, and behavior changes",
    ))
    
    # Product/service risk
    product_risk_score = await aml_repo.calculate_product_risk(request.account_id)
    risk_factors.append(RiskFactor(
        factor_type="product_service",
        weight=0.25,
        score=product_risk_score,
        description="Risk based on product types and services used",
    ))
    
    # Calculate overall weighted score
    overall_score = int(sum(
        f.score * f.weight for f in risk_factors
    ))
    
    # Determine risk level
    if overall_score >= 70:
        risk_level = "critical"
        recommended_actions = [
            "Enhanced due diligence required",
            "Transaction monitoring increased",
            "Senior management approval required for high-value transactions",
            "Consider account restriction",
        ]
    elif overall_score >= 50:
        risk_level = "high"
        recommended_actions = [
            "Enhanced monitoring",
            "Review transaction patterns weekly",
            "Verify source of funds",
        ]
    elif overall_score >= 30:
        risk_level = "medium"
        recommended_actions = [
            "Standard monitoring",
            "Periodic review",
        ]
    else:
        risk_level = "low"
        recommended_actions = ["Standard monitoring"]
    
    # Save assessment
    assessment_id = await aml_repo.save_risk_assessment(
        account_id=request.account_id,
        assessment_type=request.assessment_type,
        overall_score=overall_score,
        risk_level=risk_level,
        risk_factors=[f.model_dump() for f in risk_factors],
        recommended_actions=recommended_actions,
        assessed_by=str(token_payload.user_id),
        trigger_event=request.trigger_event,
        notes=request.notes,
    )
    
    await audit_logger.log_security_event(
        event_type="RISK_ASSESSMENT_CREATED",
        user_id=str(token_payload.user_id),
        application_id=str(token_payload.application_id),
        details={
            "assessment_id": str(assessment_id),
            "account_id": str(request.account_id),
            "risk_level": risk_level,
            "overall_score": overall_score,
        },
        ip_address=http_request.client.host if http_request.client else None,
    )
    
    next_review_date = (datetime.now() + __import__('datetime').timedelta(days=90)).isoformat()
    
    return RiskAssessmentResponse(
        assessment_id=assessment_id,
        account_id=request.account_id,
        overall_risk_score=overall_score,
        risk_level=risk_level,
        risk_factors=risk_factors,
        recommended_actions=recommended_actions,
        assessed_at=datetime.now().isoformat(),
        assessed_by=str(token_payload.user_id),
        next_review_date=next_review_date,
    )


@router.get(
    "/risk/account/{account_id}/assessments",
    response_model=List[RiskAssessmentResponse],
    summary="Get Risk Assessment History",
    description="Get historical risk assessments for an account. Rate limited to 10/min.",
)
async def get_risk_assessment_history(
    http_request: Request,
    account_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlAmlAlertRepository = Depends(get_aml_repo),
    limit: int = Query(10, ge=1, le=50),
    offset: int = Query(0, ge=0),
):
    """Get historical risk assessments for an account."""
    await rate_limit_compliance(http_request)
    
    assessments = await repo.get_risk_assessments(account_id, limit, offset)
    
    return [
        RiskAssessmentResponse(
            assessment_id=a["assessment_id"],
            account_id=a["account_id"],
            overall_risk_score=a["overall_score"],
            risk_level=a["risk_level"],
            risk_factors=[RiskFactor(**f) for f in a.get("risk_factors", [])],
            recommended_actions=a.get("recommended_actions", []),
            assessed_at=a["assessed_at"].isoformat() if a.get("assessed_at") else "",
            assessed_by=a["assessed_by"],
            next_review_date=a["next_review_date"].isoformat() if a.get("next_review_date") else "",
        )
        for a in assessments
    ]
