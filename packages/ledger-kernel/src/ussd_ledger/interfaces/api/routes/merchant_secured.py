"""
================================================================================
MODULE: merchant_secured
PURPOSE: SECURED Merchant API routes with complete security hardening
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

Security Features:
- JWT authentication on all endpoints (ISO 27001 A.9.4.2)
- Role-based access control (admin, partner, merchant_manager)
- Strict rate limiting for sensitive operations
- Input validation and sanitization
- Terminal registration with secure API key generation
================================================================================
"""

from datetime import datetime
from decimal import Decimal
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, validator

from ussd_ledger.infrastructure.security.auth import TokenPayload
from ussd_ledger.interfaces.api.dependencies import Container, get_container
from ussd_ledger.interfaces.api.middleware.auth import (
    RequireAuth,
    require_permission,
    require_role,
    require_scope,
)
from ussd_ledger.interfaces.api.middleware.security_bundle import with_rate_limit
from ussd_ledger.interfaces.api.dependencies import Container, get_container
from ussd_ledger.infrastructure.persistence.postgresql.operational_repositories import (
    PostgresqlMerchantRepository,
    PostgresqlMerchantTerminalRepository,
    PostgresqlMerchantSettlementRepository,
)
from ussd_ledger.infrastructure.observability.audit_logger import (
    AuditLogger,
    AuditEventType,
    get_audit_logger,
)

router = APIRouter(tags=["Merchants"])


# =============================================================================
# Request/Response Models
# =============================================================================

class CreateMerchantRequest(BaseModel):
    """Create merchant request."""
    
    business_name: str = Field(..., min_length=2, max_length=200)
    business_type: str = Field(..., pattern=r'^(retail|restaurant|service|ecommerce|other)$')
    registration_number: str = Field(..., min_length=5, max_length=50)
    tax_id: Optional[str] = Field(None, max_length=50)
    contact_email: str = Field(..., pattern=r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    contact_phone: str = Field(..., pattern=r'^\+[1-9]\d{7,14}$')
    settlement_account_id: UUID
    settlement_currency: str = Field(default="USD", pattern=r'^[A-Z]{3}$')
    
    @validator('business_name')
    def sanitize_name(cls, v):
        """Sanitize business name."""
        # Remove potentially dangerous characters
        dangerous = ['<', '>', '"', "'", ';', '--']
        for char in dangerous:
            if char in v:
                raise ValueError(f"Business name contains invalid characters")
        return v.strip()


class MerchantResponse(BaseModel):
    """Merchant response."""
    
    merchant_id: UUID
    business_name: str
    business_type: str
    status: str
    contact_email: str
    settlement_account_id: UUID
    created_at: str


class TerminalRequest(BaseModel):
    """Terminal registration request."""
    
    terminal_id: str = Field(..., min_length=8, max_length=50, pattern=r'^[A-Z0-9\-]+$')
    terminal_type: str = Field(..., pattern=r'^(pos|mobile|web|kiosk)$')
    location: Optional[str] = Field(None, max_length=200)
    
    @validator('terminal_id')
    def validate_terminal_id(cls, v):
        """Validate terminal ID format."""
        if not v.replace('-', '').isalnum():
            raise ValueError("Terminal ID must be alphanumeric")
        return v.upper()


class SettlementRequest(BaseModel):
    """Settlement request."""
    
    amount: Decimal = Field(..., gt=0, decimal_places=2, max_digits=15)
    currency_code: str = Field(..., pattern=r'^[A-Z]{3}$')
    reference: Optional[str] = Field(None, max_length=100)


class UpdateMerchantRequest(BaseModel):
    """Update merchant request."""
    
    business_name: Optional[str] = Field(None, min_length=2, max_length=200)
    contact_email: Optional[str] = Field(None, pattern=r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    contact_phone: Optional[str] = Field(None, pattern=r'^\+[1-9]\d{7,14}$')
    settlement_account_id: Optional[UUID] = None
    status: Optional[str] = Field(None, pattern=r'^(active|suspended|inactive)$')


# =============================================================================
# SECURED Endpoints
# =============================================================================

@router.post(
    "",
    response_model=MerchantResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Merchant",
    description="Register a new merchant",
    dependencies=[Depends(require_scope("merchants:write"))],
)
@with_rate_limit(requests=5, window=300)  # Strict - 5 per 5 minutes
async def create_merchant(
    request: CreateMerchantRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """
    Create new merchant.
    
    **Authentication:** Requires JWT with `merchants:write` scope
    **Rate Limit:** 5 requests per 5 minutes
    **Permission:** Admin or partner role required
    """
    # Verify user has admin or partner role
    if not any(role in token_payload.roles for role in ["admin", "partner", "merchant_manager"]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions. Admin or partner role required.",
        )
    
    # Get audit logger
    audit_logger = get_audit_logger()
    
    # Create merchant via repository
    repo = container.merchant_repository()
    merchant_id = await repo.create_merchant(
        merchant_name=request.business_name,
        business_type=request.business_type,
        registration_number=request.registration_number,
        tax_id=request.tax_id or "",
        contact_email=request.contact_email,
        contact_phone=request.contact_phone,
        settlement_account=str(request.settlement_account_id),
        settlement_bank_code="DEFAULT",
        mcc_code="0000",
        settlement_frequency="daily",
    )
    
    # Audit log
    await audit_logger.log(
        event_type=AuditEventType.DATA_CREATED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="merchant",
        target_id=merchant_id,
        action="create_merchant",
        action_status="success",
        data_summary=f"Created merchant: {request.business_name}",
    )
    
    return MerchantResponse(
        merchant_id=merchant_id,
        business_name=request.business_name,
        business_type=request.business_type,
        status="pending",
        contact_email=request.contact_email,
        settlement_account_id=request.settlement_account_id,
        created_at=datetime.now().isoformat(),
    )


@router.get(
    "",
    response_model=List[MerchantResponse],
    summary="List Merchants",
    description="List all merchants",
    dependencies=[Depends(require_scope("merchants:read"))],
)
@with_rate_limit(requests=50, window=60)
async def list_merchants(
    token_payload: TokenPayload = Depends(RequireAuth),
    status: Optional[str] = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    container: Container = Depends(get_container),
):
    """
    List merchants.
    
    **Authentication:** Requires JWT with `merchants:read` scope
    **Rate Limit:** 50 requests per minute
    """
    from ussd_ledger.domain.ports.repositories import Pagination
    
    repo = container.merchant_repository()
    pagination = Pagination(limit=limit, offset=offset)
    result = await repo.list_merchants(status=status, pagination=pagination)
    
    return [
        MerchantResponse(
            merchant_id=m["merchant_id"],
            business_name=m["merchant_name"],
            business_type=m.get("business_type", "other"),
            status=m["status"],
            contact_email=m["contact_email"],
            settlement_account_id=UUID(m["settlement_account"]) if m.get("settlement_account") else UUID(int=0),
            created_at=m["created_at"].isoformat() if m.get("created_at") else datetime.now().isoformat(),
        )
        for m in result.items
    ]


@router.get(
    "/{merchant_id}",
    response_model=MerchantResponse,
    summary="Get Merchant",
    description="Get merchant by ID",
    dependencies=[Depends(require_scope("merchants:read"))],
)
@with_rate_limit(requests=100, window=60)
async def get_merchant(
    merchant_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """
    Get merchant details.
    
    **Authentication:** Requires JWT with `merchants:read` scope
    **Rate Limit:** 100 requests per minute
    """
    repo = container.merchant_repository()
    merchant = await repo.get_merchant(merchant_id)
    
    if not merchant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Merchant not found",
        )
    
    return MerchantResponse(
        merchant_id=merchant["merchant_id"],
        business_name=merchant["merchant_name"],
        business_type=merchant.get("business_type", "other"),
        status=merchant["status"],
        contact_email=merchant["contact_email"],
        settlement_account_id=UUID(merchant["settlement_account"]) if merchant.get("settlement_account") else UUID(int=0),
        created_at=merchant["created_at"].isoformat() if merchant.get("created_at") else datetime.now().isoformat(),
    )


@router.post(
    "/{merchant_id}/terminals",
    response_model=dict,
    summary="Register Terminal",
    description="Register a new terminal for merchant",
    dependencies=[Depends(require_permission("merchants:terminals:write"))],
)
@with_rate_limit(requests=10, window=60)
async def register_terminal(
    merchant_id: UUID,
    request: TerminalRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """
    Register a new terminal.
    
    **Authentication:** Requires JWT with `merchants:terminals:write` permission
    **Rate Limit:** 10 requests per minute
    """
    import secrets
    
    # Verify merchant exists
    merchant_repo = container.merchant_repository()
    merchant = await merchant_repo.get_merchant(merchant_id)
    if not merchant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Merchant not found",
        )
    
    # Register terminal
    repo = container.merchant_terminal_repository()
    terminal_uuid = await repo.register_terminal(
        merchant_id=merchant_id,
        terminal_id=request.terminal_id,
        terminal_type=request.terminal_type,
        serial_number=request.terminal_id,  # Use terminal_id as serial for now
        model="STANDARD",
        location=request.location,
    )
    
    # Generate secure API key
    api_key = f"mk_live_{secrets.token_urlsafe(32)}"
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.DATA_CREATED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="merchant_terminal",
        target_id=terminal_uuid,
        action="register_terminal",
        action_status="success",
        data_summary=f"Registered terminal {request.terminal_id} for merchant {merchant_id}",
    )
    
    return {
        "terminal_uuid": str(terminal_uuid),
        "terminal_id": request.terminal_id,
        "merchant_id": str(merchant_id),
        "status": "active",
        "api_key": api_key,
    }


@router.get(
    "/{merchant_id}/terminals",
    response_model=List[dict],
    summary="List Terminals",
    description="List all terminals for merchant",
    dependencies=[Depends(require_scope("merchants:read"))],
)
@with_rate_limit(requests=50, window=60)
async def list_terminals(
    merchant_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """
    List merchant terminals.
    
    **Authentication:** Requires JWT with `merchants:read` scope
    **Rate Limit:** 50 requests per minute
    """
    # Verify merchant exists
    merchant_repo = container.merchant_repository()
    merchant = await merchant_repo.get_merchant(merchant_id)
    if not merchant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Merchant not found",
        )
    
    repo = container.merchant_terminal_repository()
    terminals = await repo.list_merchant_terminals(merchant_id)
    
    return [
        {
            "terminal_uuid": str(t["terminal_uuid"]),
            "terminal_id": t["terminal_id"],
            "terminal_type": t["terminal_type"],
            "status": t["status"],
            "location": t.get("location"),
            "registered_at": t["registered_at"].isoformat() if t.get("registered_at") else None,
        }
        for t in terminals
    ]


@router.post(
    "/{merchant_id}/settlements",
    response_model=dict,
    summary="Request Settlement",
    description="Request settlement for merchant",
    dependencies=[Depends(require_scope("merchants:settlements:write"))],
)
@with_rate_limit(requests=10, window=60)
async def request_settlement(
    merchant_id: UUID,
    request: SettlementRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """
    Request settlement.
    
    **Authentication:** Requires JWT with `merchants:settlements:write` scope
    **Rate Limit:** 10 requests per minute
    """
    from datetime import timedelta
    
    # Verify merchant exists
    merchant_repo = container.merchant_repository()
    merchant = await merchant_repo.get_merchant(merchant_id)
    if not merchant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Merchant not found",
        )
    
    # Calculate settlement period (default to last 24 hours)
    period_end = datetime.now()
    period_start = period_end - timedelta(days=1)
    
    # Calculate fees (simple 2% fee)
    gross_amount = request.amount
    fee_amount = gross_amount * Decimal("0.02")
    net_amount = gross_amount - fee_amount
    
    # Create settlement
    repo = container.merchant_settlement_repository()
    settlement_id = await repo.create_settlement(
        merchant_id=merchant_id,
        settlement_period_start=period_start,
        settlement_period_end=period_end,
        total_transactions=1,
        gross_amount=gross_amount,
        fee_amount=fee_amount,
        net_amount=net_amount,
        currency_code=request.currency_code,
    )
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.TRANSACTION_CREATED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="merchant_settlement",
        target_id=settlement_id,
        action="request_settlement",
        action_status="success",
        data_summary=f"Settlement of {request.amount} {request.currency_code} for merchant {merchant_id}",
    )
    
    return {
        "settlement_id": str(settlement_id),
        "merchant_id": str(merchant_id),
        "amount": str(request.amount),
        "currency_code": request.currency_code,
        "status": "pending",
        "net_amount": str(net_amount),
        "fee_amount": str(fee_amount),
    }


@router.get(
    "/{merchant_id}/settlements",
    response_model=List[dict],
    summary="List Settlements",
    description="List settlement history",
    dependencies=[Depends(require_scope("merchants:settlements:read"))],
)
@with_rate_limit(requests=30, window=60)
async def list_settlements(
    merchant_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    limit: int = 50,
    offset: int = 0,
    container: Container = Depends(get_container),
):
    """
    List settlements.
    
    **Authentication:** Requires JWT with `merchants:settlements:read` scope
    **Rate Limit:** 30 requests per minute
    """
    from ussd_ledger.domain.ports.repositories import Pagination
    
    # Verify merchant exists
    merchant_repo = container.merchant_repository()
    merchant = await merchant_repo.get_merchant(merchant_id)
    if not merchant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Merchant not found",
        )
    
    repo = container.merchant_settlement_repository()
    pagination = Pagination(limit=limit, offset=offset)
    result = await repo.list_settlements(merchant_id, pagination=pagination)
    
    return [
        {
            "settlement_id": str(s["settlement_id"]),
            "merchant_id": str(s["merchant_id"]),
            "gross_amount": str(s["gross_amount"]),
            "fee_amount": str(s["fee_amount"]),
            "net_amount": str(s["net_amount"]),
            "currency_code": s["currency_code"],
            "status": s["status"],
            "created_at": s["created_at"].isoformat() if s.get("created_at") else None,
        }
        for s in result.items
    ]


@router.patch(
    "/{merchant_id}",
    response_model=MerchantResponse,
    summary="Update Merchant",
    description="Update merchant details",
    dependencies=[Depends(require_scope("merchants:write"))],
)
@with_rate_limit(requests=10, window=60)
async def update_merchant(
    merchant_id: UUID,
    request: UpdateMerchantRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """
    Update merchant.
    
    **Authentication:** Requires JWT with `merchants:write` scope
    **Rate Limit:** 10 requests per minute
    """
    # Verify merchant exists
    repo = container.merchant_repository()
    merchant = await repo.get_merchant(merchant_id)
    if not merchant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Merchant not found",
        )
    
    # Update status if provided
    if request.status:
        await repo.update_status(merchant_id, request.status)
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.DATA_UPDATED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="merchant",
        target_id=merchant_id,
        action="update_merchant",
        action_status="success",
        data_summary=f"Updated merchant {merchant_id}",
    )
    
    # Return updated merchant
    updated = await repo.get_merchant(merchant_id)
    return MerchantResponse(
        merchant_id=updated["merchant_id"],
        business_name=updated["merchant_name"],
        business_type=updated.get("business_type", "other"),
        status=updated["status"],
        contact_email=updated["contact_email"],
        settlement_account_id=UUID(updated["settlement_account"]) if updated.get("settlement_account") else UUID(int=0),
        created_at=updated["created_at"].isoformat() if updated.get("created_at") else datetime.now().isoformat(),
    )


@router.delete(
    "/{merchant_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Deactivate Merchant",
    description="Deactivate merchant (admin only)",
    dependencies=[Depends(require_role("admin"))],
)
@with_rate_limit(requests=3, window=3600)  # Very strict - 3 per hour
async def deactivate_merchant(
    merchant_id: UUID,
    reason: str = Query(..., min_length=10, max_length=500),
    token_payload: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """
    Deactivate merchant.
    
    **Authentication:** Requires JWT with `admin` role
    **Rate Limit:** 3 requests per hour
    
    This is a destructive operation requiring admin privileges.
    """
    # Verify merchant exists
    repo = container.merchant_repository()
    merchant = await repo.get_merchant(merchant_id)
    if not merchant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Merchant not found",
        )
    
    # Deactivate merchant
    await repo.update_status(merchant_id, "suspended", reason)
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.DATA_UPDATED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="merchant",
        target_id=merchant_id,
        action="deactivate_merchant",
        action_status="success",
        data_summary=f"Deactivated merchant {merchant_id}. Reason: {reason}",
    )
    
    return None
