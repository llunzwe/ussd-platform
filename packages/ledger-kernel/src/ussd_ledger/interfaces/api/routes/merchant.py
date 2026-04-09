"""Merchant management API routes."""

from datetime import datetime
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from ussd_ledger.domain.ports.auth import AuthContext
from ussd_ledger.interfaces.api.dependencies import get_auth_context, get_container

router = APIRouter(tags=["Merchant Management"])


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_merchant(
    merchant_name: str,
    business_type: str,
    registration_number: str,
    tax_id: str,
    contact_email: str,
    contact_phone: str,
    settlement_account: str,
    settlement_bank_code: str,
    mcc_code: str,
    settlement_frequency: str = "daily",
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Create merchant."""
    repo = container.merchant_repository()
    merchant_id = await repo.create_merchant(
        merchant_name=merchant_name,
        business_type=business_type,
        registration_number=registration_number,
        tax_id=tax_id,
        contact_email=contact_email,
        contact_phone=contact_phone,
        settlement_account=settlement_account,
        settlement_bank_code=settlement_bank_code,
        mcc_code=mcc_code,
        settlement_frequency=settlement_frequency,
    )
    return {"merchant_id": str(merchant_id)}


@router.get("/{merchant_id}")
async def get_merchant(
    merchant_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Get merchant by ID."""
    repo = container.merchant_repository()
    return await repo.get_merchant(merchant_id)


@router.get("")
async def list_merchants(
    status: Optional[str] = None,
    business_type: Optional[str] = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """List merchants."""
    repo = container.merchant_repository()
    from ussd_ledger.domain.ports.repositories import Pagination
    pagination = Pagination(limit=limit, offset=offset)
    return await repo.list_merchants(status, business_type, pagination)


@router.post("/{merchant_id}/terminals", status_code=status.HTTP_201_CREATED)
async def register_terminal(
    merchant_id: UUID,
    terminal_id: str,
    terminal_type: str,
    serial_number: str,
    model: str,
    location: Optional[str] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Register merchant terminal."""
    repo = container.merchant_terminal_repository()
    terminal_uuid = await repo.register_terminal(
        merchant_id=merchant_id,
        terminal_id=terminal_id,
        terminal_type=terminal_type,
        serial_number=serial_number,
        model=model,
        location=location,
    )
    return {"terminal_uuid": str(terminal_uuid)}


@router.get("/{merchant_id}/terminals")
async def list_merchant_terminals(
    merchant_id: UUID,
    status: Optional[str] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """List merchant terminals."""
    repo = container.merchant_terminal_repository()
    return await repo.list_merchant_terminals(merchant_id, status)


@router.get("/{merchant_id}/settlements")
async def list_settlements(
    merchant_id: UUID,
    status: Optional[str] = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """List merchant settlements."""
    repo = container.merchant_settlement_repository()
    from ussd_ledger.domain.ports.repositories import Pagination
    pagination = Pagination(limit=limit, offset=offset)
    return await repo.list_settlements(merchant_id, status, pagination)


@router.post("/{merchant_id}/settlements", status_code=status.HTTP_201_CREATED)
async def create_settlement(
    merchant_id: UUID,
    settlement_period_start: datetime,
    settlement_period_end: datetime,
    total_transactions: int,
    gross_amount: Decimal,
    fee_amount: Decimal,
    net_amount: Decimal,
    currency_code: str,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Create settlement batch."""
    repo = container.merchant_settlement_repository()
    settlement_id = await repo.create_settlement(
        merchant_id=merchant_id,
        settlement_period_start=settlement_period_start,
        settlement_period_end=settlement_period_end,
        total_transactions=total_transactions,
        gross_amount=gross_amount,
        fee_amount=fee_amount,
        net_amount=net_amount,
        currency_code=currency_code,
    )
    return {"settlement_id": str(settlement_id)}
