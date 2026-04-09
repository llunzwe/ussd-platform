"""Extended accounts API routes - Account Management."""

from datetime import datetime
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from ussd_ledger.domain.ports.auth import AuthContext
from ussd_ledger.interfaces.api.dependencies import get_auth_context, get_container

router = APIRouter(tags=["Account Management"])


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_account(
    account_number: str,
    account_type: str,
    currency_code: str,
    customer_id: UUID,
    branch_code: str,
    status: str = "active",
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Create core account."""
    repo = container.core_account_repository()
    account_id = await repo.create_account(
        account_number=account_number,
        account_type=account_type,
        currency_code=currency_code,
        customer_id=customer_id,
        branch_code=branch_code,
        status=status,
    )
    return {"account_id": str(account_id)}


@router.get("/{account_id}")
async def get_account(
    account_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Get account by ID."""
    repo = container.core_account_repository()
    return await repo.get_account(account_id)


@router.get("/by-number/{account_number}")
async def get_account_by_number(
    account_number: str,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Get account by account number."""
    repo = container.core_account_repository()
    return await repo.get_account_by_number(account_number)


@router.get("")
async def search_accounts(
    account_number: Optional[str] = None,
    account_type: Optional[str] = None,
    status: Optional[str] = None,
    branch_code: Optional[str] = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Search accounts."""
    repo = container.core_account_repository()
    from ussd_ledger.domain.ports.repositories import Pagination
    pagination = Pagination(limit=limit, offset=offset)
    return await repo.search_accounts(
        account_number, account_type, status, branch_code, pagination
    )


# =============================================================================
# Balance Management
# =============================================================================

@router.get("/{account_id}/balance")
async def get_balance(
    account_id: UUID,
    currency_code: Optional[str] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Get account balance."""
    repo = container.account_balance_repository()
    return await repo.get_balance(account_id, currency_code)


@router.post("/{account_id}/balance/hold")
async def place_hold(
    account_id: UUID,
    currency_code: str,
    hold_amount: Decimal,
    hold_reason: str,
    hold_expires_at: Optional[datetime] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Place hold on account balance."""
    repo = container.account_balance_repository()
    hold_id = await repo.place_hold(
        account_id=account_id,
        currency_code=currency_code,
        hold_amount=hold_amount,
        hold_reason=hold_reason,
        hold_expires_at=hold_expires_at,
    )
    return {"hold_id": str(hold_id)}


@router.post("/holds/{hold_id}/release")
async def release_hold(
    hold_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Release balance hold."""
    repo = container.account_balance_repository()
    released = await repo.release_hold(hold_id)
    return {"released": released}


# =============================================================================
# Account Limits
# =============================================================================

@router.post("/{account_id}/limits")
async def set_limit(
    account_id: UUID,
    limit_type: str,
    limit_amount: Decimal,
    currency_code: str,
    period: Optional[str] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Set account limit."""
    repo = container.account_limit_repository()
    limit_id = await repo.set_limit(
        account_id=account_id,
        limit_type=limit_type,
        limit_amount=limit_amount,
        currency_code=currency_code,
        period=period,
    )
    return {"limit_id": str(limit_id)}


@router.get("/{account_id}/limits")
async def get_limits(
    account_id: UUID,
    limit_type: Optional[str] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Get account limits."""
    repo = container.account_limit_repository()
    return await repo.get_limits(account_id, limit_type)


@router.post("/{account_id}/limits/check")
async def check_limit(
    account_id: UUID,
    limit_type: str,
    amount: Decimal,
    currency_code: str,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Check if transaction exceeds limit."""
    repo = container.account_limit_repository()
    return await repo.check_limit(account_id, limit_type, amount, currency_code)


# =============================================================================
# Virtual Accounts
# =============================================================================

@router.post("/{account_id}/virtual-accounts", status_code=status.HTTP_201_CREATED)
async def create_virtual_account(
    account_id: UUID,
    virtual_account_number: str,
    virtual_account_name: str,
    purpose: Optional[str] = None,
    expiry_date: Optional[datetime] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Create virtual account."""
    repo = container.virtual_account_repository()
    virtual_id = await repo.create_virtual_account(
        parent_account_id=account_id,
        virtual_account_number=virtual_account_number,
        virtual_account_name=virtual_account_name,
        purpose=purpose,
        expiry_date=expiry_date,
    )
    return {"virtual_account_id": str(virtual_id)}


@router.get("/{account_id}/virtual-accounts")
async def list_virtual_accounts(
    account_id: UUID,
    status: Optional[str] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """List virtual accounts for parent."""
    repo = container.virtual_account_repository()
    return await repo.list_parent_virtual_accounts(account_id, status)


# =============================================================================
# Account Membership
# =============================================================================

@router.post("/{account_id}/members")
async def add_member(
    account_id: UUID,
    user_id: UUID,
    role: str,
    permissions: List[str],
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Add member to account."""
    repo = container.account_membership_repository()
    membership_id = await repo.add_member(
        account_id=account_id,
        user_id=user_id,
        role=role,
        permissions=permissions,
        granted_by=auth.user_id,
    )
    return {"membership_id": str(membership_id)}


@router.get("/{account_id}/members")
async def list_members(
    account_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """List account members."""
    repo = container.account_membership_repository()
    return await repo.list_account_members(account_id)


@router.delete("/{account_id}/members/{user_id}")
async def remove_member(
    account_id: UUID,
    user_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Remove member from account."""
    repo = container.account_membership_repository()
    removed = await repo.remove_member(account_id, user_id, auth.user_id)
    return {"removed": removed}
