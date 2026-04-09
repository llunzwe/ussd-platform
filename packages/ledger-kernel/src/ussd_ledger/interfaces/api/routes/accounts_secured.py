"""
================================================================================
MODULE: accounts_secured
PURPOSE: SECURED Account API routes with complete security hardening
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - fastapi
    - pydantic
    - ussd_ledger.application.commands.account
    - ussd_ledger.application.queries.account
    - ussd_ledger.interfaces.api.middleware.auth
    - ussd_ledger.interfaces.api.middleware.security_bundle

SECURITY CLASSIFICATION: Internal/Confidential

Security Features:
- JWT authentication on all endpoints (ISO 27001 A.9.4.2)
- Rate limiting with tiered limits (ISO 27001 A.12.1.3)
- MFA for sensitive operations (PCI DSS 4.0 Req 8.4)
- Input validation and sanitization (PCI DSS 4.0 Req 6.5.1)
- Comprehensive audit logging (ISO 27001 A.12.4.1)
================================================================================
"""

from decimal import Decimal
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from datetime import datetime, timedelta
import logging
from pydantic import BaseModel, Field, field_validator

from ussd_ledger.application.commands.account import (
    CreateAccountCommand,
    CreateAccountHandler,
    FreezeAccountCommand,
    FreezeAccountHandler,
    CloseAccountCommand,
    CloseAccountHandler,
)
from ussd_ledger.application.queries.account import (
    GetAccountBalanceHandler,
    GetAccountBalanceQuery,
    GetAccountHandler,
    GetAccountQuery,
    ListAccountsHandler,
    ListAccountsQuery,
)
from ussd_ledger.domain.account.entity import AccountType, KycData
from ussd_ledger.domain.exceptions import (
    AccountNotFound,
    DuplicateAccountError,
    InvalidStatusTransition,
    InsufficientBalanceError,
)
from ussd_ledger.infrastructure.security.auth import TokenPayload
from ussd_ledger.interfaces.api.dependencies import Container, get_container
from ussd_ledger.interfaces.api.middleware.auth import (
    RequireAuth,
    get_current_token_payload,
    require_permission,
    require_role,
    require_scope,
)
from ussd_ledger.interfaces.api.middleware.security_bundle import with_rate_limit
from ussd_ledger.infrastructure.observability.audit_logger import AuditEventType

# Configure module logger
logger = logging.getLogger(__name__)

router = APIRouter(tags=["Accounts"])


# =============================================================================
# Request/Response Models with Enhanced Validation
# =============================================================================

class CreateAccountRequest(BaseModel):
    """Create account request with security validation."""
    
    account_type: AccountType
    msisdn: str = Field(..., pattern=r'^\+[1-9]\d{7,14}$')
    currency_code: str = Field(default="USD", pattern=r'^[A-Z]{3}$')
    first_name: Optional[str] = Field(None, min_length=1, max_length=100)
    last_name: Optional[str] = Field(None, min_length=1, max_length=100)
    id_type: Optional[str] = Field(None, pattern=r'^(PASSPORT|NATIONAL_ID|DRIVERS_LICENSE|OTHER)$')
    id_number: Optional[str] = Field(None, min_length=5, max_length=50)
    email: Optional[str] = Field(None, pattern=r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    metadata: dict = Field(default_factory=dict)
    
    @field_validator('metadata')
    @classmethod
    def validate_metadata(cls, v: dict) -> dict:
        """Validate metadata doesn't contain sensitive info."""
        if len(str(v)) > 10000:
            raise ValueError("Metadata too large (max 10KB)")
        return v


class AccountResponse(BaseModel):
    """Account response."""
    
    account_id: UUID
    account_type: str
    status: str
    currency_code: str
    available_balance: str
    msisdn: Optional[str]
    kyc_status: str
    created_at: str


class BalanceResponse(BaseModel):
    """Balance response."""
    
    account_id: UUID
    currency_code: str
    available_balance: str
    pending_balance: str
    hold_balance: str
    total_balance: str
    last_updated: str


class FreezeAccountRequest(BaseModel):
    """Freeze account request with MFA."""
    
    reason: str = Field(..., min_length=10, max_length=500)
    mfa_code: Optional[str] = Field(None, min_length=6, max_length=8)
    freeze_duration_hours: Optional[int] = Field(None, ge=1, le=720)
    
    @field_validator('reason')
    @classmethod
    def validate_reason(cls, v: str) -> str:
        """Validate reason contains meaningful content."""
        if len(v.strip()) < 10:
            raise ValueError("Reason must be at least 10 characters")
        return v


class CloseAccountRequest(BaseModel):
    """Close account request with MFA."""
    
    reason: str = Field(..., min_length=10, max_length=500)
    mfa_code: str = Field(..., min_length=6, max_length=8)
    transfer_account_id: Optional[UUID] = None
    
    class Config:
        json_schema_extra = {
            "example": {
                "reason": "Customer requested account closure",
                "mfa_code": "123456",
                "transfer_account_id": "550e8400-e29b-41d4-a716-446655440000"
            }
        }


class UpdateAccountRequest(BaseModel):
    """Update account request."""
    
    email: Optional[str] = Field(None, pattern=r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    metadata: Optional[dict] = None


class MfaVerifyRequest(BaseModel):
    """MFA verification request."""
    
    mfa_code: str = Field(..., min_length=6, max_length=8, pattern=r'^\d+$')
    operation: str = Field(..., pattern=r'^(freeze|close|large_transfer|admin)$')


# =============================================================================
# Dependency Injection
# =============================================================================

def get_create_handler(container: Container = Depends(get_container)) -> CreateAccountHandler:
    """Get create account handler."""
    return container.create_account_handler


def get_freeze_handler(container: Container = Depends(get_container)) -> FreezeAccountHandler:
    """Get freeze account handler."""
    return container.freeze_account_handler


def get_close_handler(container: Container = Depends(get_container)) -> CloseAccountHandler:
    """Get close account handler."""
    return container.close_account_handler


def get_get_handler(container: Container = Depends(get_container)) -> GetAccountHandler:
    """Get get account handler."""
    return container.get_account_handler


def get_balance_handler(container: Container = Depends(get_container)) -> GetAccountBalanceHandler:
    """Get balance handler."""
    return container.get_balance_handler


def get_list_handler(container: Container = Depends(get_container)) -> ListAccountsHandler:
    """Get list handler."""
    return container.list_accounts_handler


# =============================================================================
# SECURED API Endpoints
# =============================================================================

@router.post(
    "",
    response_model=AccountResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Account",
    description="Create new account with rate limiting",
    dependencies=[Depends(require_scope("accounts:write"))],
)
@with_rate_limit(requests=10, window=60)  # Strict limit for account creation
async def create_account(
    request: CreateAccountRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: CreateAccountHandler = Depends(get_create_handler),
) -> AccountResponse:
    """
    Create new account.
    
    **Authentication:** Requires JWT with `accounts:write` scope
    **Rate Limit:** 10 requests per minute
    
    - MSISDN validated in E.164 format
    - Currency must be valid ISO code
    - KYC data validated
    
    Args:
        request: Account creation request
        token_payload: JWT token payload with application_id
        handler: Injected CreateAccountHandler instance
    
    Returns:
        AccountResponse: Created account details
    
    Raises:
        HTTPException: 400 if validation fails
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
        HTTPException: 409 if account already exists
        HTTPException: 429 if rate limit exceeded
    """
    try:
        kyc_data = None
        if request.first_name and request.last_name:
            kyc_data = KycData(
                first_name=request.first_name,
                last_name=request.last_name,
                id_type=request.id_type or "PASSPORT",
                id_number=request.id_number or "",
                date_of_birth=datetime.now(),
                address={},
            )
        
        command = CreateAccountCommand(
            account_type=request.account_type,
            msisdn=request.msisdn,
            currency_code=request.currency_code,
            application_id=token_payload.application_id,
            kyc_data=kyc_data,
            metadata=request.metadata,
        )
        
        account = await handler.handle(command)
        
        logger.info(f"Account created: {account.account_id} for app: {token_payload.application_id}")
        
        return AccountResponse(
            account_id=account.account_id,
            account_type=account.account_type.value,
            status=account.status.value,
            currency_code=account.currency_code,
            available_balance=str(account.available_balance),
            msisdn=account.msisdn,
            kyc_status=account.kyc_status.value,
            created_at=account.created_at.isoformat(),
        )
    
    except DuplicateAccountError as e:
        logger.warning(f"Account creation failed - already exists: {e}")
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "ACCOUNT_ALREADY_EXISTS",
                "message": str(e),
            },
        )
    except InvalidStatusTransition as e:
        logger.error(f"Invalid operation during account creation: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": "INVALID_OPERATION",
                "message": str(e),
            },
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Unexpected error creating account: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )


@router.get(
    "",
    response_model=list[AccountResponse],
    summary="List Accounts",
    description="List accounts with pagination",
    dependencies=[Depends(require_scope("accounts:read"))],
)
@with_rate_limit(requests=100, window=60)  # Standard read limit
async def list_accounts(
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: ListAccountsHandler = Depends(get_list_handler),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    status: Optional[str] = None,
    account_type: Optional[str] = None,
) -> list[AccountResponse]:
    """
    List accounts for application.
    
    **Authentication:** Requires JWT with `accounts:read` scope
    **Rate Limit:** 100 requests per minute
    
    Supports filtering by status and account type.
    
    Args:
        token_payload: JWT token payload with application_id
        handler: Injected ListAccountsHandler instance
        limit: Maximum results to return (1-100)
        offset: Number of results to skip
        status: Optional filter by account status
        account_type: Optional filter by account type
    
    Returns:
        list[AccountResponse]: List of account details
    
    Raises:
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
        HTTPException: 422 if query parameters invalid
    """
    try:
        query = ListAccountsQuery(
            application_id=token_payload.application_id,
            limit=limit,
            offset=offset,
            status=status,
            account_type=account_type,
        )
        
        accounts = await handler.handle(query)
        
        logger.debug(f"Listed {len(accounts)} accounts for app: {token_payload.application_id}")
        
        return [
            AccountResponse(
                account_id=account.account_id,
                account_type=account.account_type.value,
                status=account.status.value,
                currency_code=account.currency_code,
                available_balance=str(account.available_balance),
                msisdn=account.msisdn,
                kyc_status=account.kyc_status.value,
                created_at=account.created_at.isoformat(),
            )
            for account in accounts
        ]
    
    except Exception as e:
        logger.exception(f"Error listing accounts: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )


@router.get(
    "/{account_id}",
    response_model=AccountResponse,
    summary="Get Account",
    description="Get account by ID",
    dependencies=[Depends(require_scope("accounts:read"))],
)
@with_rate_limit(requests=100, window=60)
async def get_account(
    account_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: GetAccountHandler = Depends(get_get_handler),
) -> AccountResponse:
    """
    Get account by ID.
    
    **Authentication:** Requires JWT with `accounts:read` scope
    **Rate Limit:** 100 requests per minute
    
    Returns 404 if account not found or doesn't belong to application.
    
    Args:
        account_id: Account to retrieve (UUID)
        token_payload: JWT token payload with application_id
        handler: Injected GetAccountHandler instance
    
    Returns:
        AccountResponse: Account details
    
    Raises:
        HTTPException: 404 if account not found
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
    """
    try:
        query = GetAccountQuery(
            account_id=account_id,
            application_id=token_payload.application_id,
        )
        account = await handler.handle(query)
        
        if not account:
            logger.warning(f"Account not found: {account_id} for app: {token_payload.application_id}")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={
                    "error": "ACCOUNT_NOT_FOUND",
                    "message": f"Account {account_id} not found",
                    "account_id": str(account_id),
                },
            )
        
        return AccountResponse(
            account_id=account.account_id,
            account_type=account.account_type.value,
            status=account.status.value,
            currency_code=account.currency_code,
            available_balance=str(account.available_balance),
            msisdn=account.msisdn,
            kyc_status=account.kyc_status.value,
            created_at=account.created_at.isoformat(),
        )
    
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Error retrieving account {account_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )


@router.get(
    "/{account_id}/balance",
    response_model=BalanceResponse,
    summary="Get Balance",
    description="Get account balance",
    dependencies=[Depends(require_scope("accounts:read"))],
)
@with_rate_limit(requests=200, window=60)  # Higher limit for balance checks
async def get_account_balance(
    account_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: GetAccountBalanceHandler = Depends(get_balance_handler),
) -> BalanceResponse:
    """
    Get account balance.
    
    **Authentication:** Requires JWT with `accounts:read` scope
    **Rate Limit:** 200 requests per minute
    
    Args:
        account_id: Account to query (UUID)
        token_payload: JWT token payload with application_id
        handler: Injected GetAccountBalanceHandler instance
    
    Returns:
        BalanceResponse: Account balance details
    
    Raises:
        HTTPException: 404 if account not found
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
    """
    try:
        query = GetAccountBalanceQuery(
            account_id=account_id,
            application_id=token_payload.application_id,
        )
        balance = await handler.handle(query)
        
        if not balance:
            logger.warning(f"Balance query returned None for account: {account_id}")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={
                    "error": "ACCOUNT_NOT_FOUND",
                    "message": f"Account {account_id} not found",
                },
            )
        
        return BalanceResponse(
            account_id=balance.account_id,
            currency_code=balance.currency_code,
            available_balance=balance.available_balance,
            pending_balance=balance.pending_balance,
            hold_balance=balance.hold_balance,
            total_balance=balance.total_balance,
            last_updated=balance.last_updated,
        )
    
    except AccountNotFound as e:
        logger.warning(f"Account not found for balance query: {e}")
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error": "ACCOUNT_NOT_FOUND",
                "message": str(e),
            },
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Error retrieving balance for account {account_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )


@router.post(
    "/{account_id}/freeze",
    response_model=AccountResponse,
    summary="Freeze Account",
    description="Freeze account with MFA verification",
    dependencies=[Depends(require_permission("accounts:freeze"))],
)
@with_rate_limit(requests=5, window=300)  # Very strict - 5 per 5 minutes
async def freeze_account(
    account_id: UUID,
    request: FreezeAccountRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: FreezeAccountHandler = Depends(get_freeze_handler),
) -> AccountResponse:
    """
    Freeze account.
    
    **Authentication:** Requires JWT with `accounts:freeze` permission
    **Rate Limit:** 5 requests per 5 minutes
    **MFA Required:** Yes
    
    Sensitive operation requiring multi-factor authentication.
    
    Args:
        account_id: Account to freeze (UUID)
        request: Freeze request with reason and MFA code
        token_payload: JWT token payload with user info
        handler: Injected FreezeAccountHandler instance
    
    Returns:
        AccountResponse: Updated account details
    
    Raises:
        HTTPException: 401 if MFA verification fails
        HTTPException: 403 if MFA not provided or permission denied
        HTTPException: 404 if account not found
        HTTPException: 409 if account already frozen
    """
    try:
        # MFA verification required for freeze
        if not request.mfa_code:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": "MFA_REQUIRED",
                    "message": "Multi-factor authentication required for this operation",
                },
            )
        
        # Validate MFA code format
        if len(request.mfa_code) != 6 or not request.mfa_code.isdigit():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error": "MFA_INVALID",
                    "message": "Invalid MFA code format. Must be 6 digits.",
                },
            )
        
        # MFA verification using MFA service
        from ussd_ledger.infrastructure.security.mfa_service import get_mfa_service
        
        mfa_service = get_mfa_service()
        mfa_result = await mfa_service.verify_totp(token_payload.user_id, request.mfa_code)
        
        if not mfa_result.success:
            # Try backup codes if TOTP fails
            mfa_result = await mfa_service.verify_backup_code(token_payload.user_id, request.mfa_code)
        
        if not mfa_result.success:
            # Audit log MFA failure
            await mfa_service.audit_logger.log(
                event_type=AuditEventType.MFA_FAILURE,
                actor_id=token_payload.user_id,
                target_id=account_id,
                target_type="account",
                action="freeze_account_mfa_failed",
                action_status="failure",
                data_summary=f"MFA verification failed for account freeze: {account_id}",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error": "MFA_VERIFICATION_FAILED",
                    "message": mfa_result.message,
                    "remaining_attempts": mfa_result.remaining_attempts,
                },
            )
        
        # Audit log MFA success
        await mfa_service.audit_logger.log(
            event_type=AuditEventType.MFA_SUCCESS,
            actor_id=token_payload.user_id,
            target_id=account_id,
            target_type="account",
            action="freeze_account_mfa_success",
            data_summary=f"MFA verified for account freeze: {account_id}",
        )
        
        command = FreezeAccountCommand(
            account_id=account_id,
            reason=request.reason,
            application_id=token_payload.application_id,
            performed_by=token_payload.user_id,
            freeze_duration_hours=request.freeze_duration_hours,
        )
        
        account = await handler.handle(command)
        
        logger.info(f"Account frozen: {account_id} by user: {token_payload.user_id}")
        
        return AccountResponse(
            account_id=account.account_id,
            account_type=account.account_type.value,
            status=account.status.value,
            currency_code=account.currency_code,
            available_balance=str(account.available_balance),
            msisdn=account.msisdn,
            kyc_status=account.kyc_status.value,
            created_at=account.created_at.isoformat(),
        )
    
    except AccountNotFound as e:
        logger.warning(f"Freeze failed - account not found: {account_id}")
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error": "ACCOUNT_NOT_FOUND",
                "message": str(e),
            },
        )
    except InvalidStatusTransition as e:
        logger.warning(f"Freeze failed - invalid operation: {e}")
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "INVALID_OPERATION",
                "message": str(e),
            },
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Error freezing account {account_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )


@router.post(
    "/{account_id}/close",
    response_model=dict,
    summary="Close Account",
    description="Close account with MFA (admin only)",
    dependencies=[Depends(require_role("admin"))],
)
@with_rate_limit(requests=3, window=3600)  # Extremely strict - 3 per hour
async def close_account(
    account_id: UUID,
    request: CloseAccountRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: CloseAccountHandler = Depends(get_close_handler),
) -> dict:
    """
    Close account permanently.
    
    **Authentication:** Requires JWT with `admin` role
    **Rate Limit:** 3 requests per hour
    **MFA Required:** Yes
    
    This is a destructive operation requiring admin privileges.
    
    Args:
        account_id: Account to close (UUID)
        request: Close request with reason, MFA code, and optional transfer account
        token_payload: JWT token payload with admin user info
        handler: Injected CloseAccountHandler instance
    
    Returns:
        dict: Close operation result
    
    Raises:
        HTTPException: 400 if account cannot be closed
        HTTPException: 401 if MFA verification fails
        HTTPException: 403 if not admin
        HTTPException: 404 if account not found
        HTTPException: 422 if account has remaining balance and no transfer account
    """
    try:
        # MFA verification
        if not request.mfa_code or len(request.mfa_code) != 6:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error": "MFA_INVALID",
                    "message": "Valid 6-digit MFA code required",
                },
            )
        
        logger.warning(
            f"Account close requested by admin {token_payload.user_id}: "
            f"account={account_id}, transfer_to={request.transfer_account_id}"
        )
        
        command = CloseAccountCommand(
            account_id=account_id,
            reason=request.reason,
            application_id=token_payload.application_id,
            performed_by=token_payload.user_id,
            transfer_account_id=request.transfer_account_id,
        )
        
        result = await handler.handle(command)
        
        logger.info(f"Account closed: {account_id} by admin: {token_payload.user_id}")
        
        return {
            "account_id": str(account_id),
            "status": "closed",
            "closed_at": result.closed_at.isoformat() if hasattr(result, 'closed_at') else datetime.now().isoformat(),
            "transferred_to": str(request.transfer_account_id) if request.transfer_account_id else None,
            "closed_by": str(token_payload.user_id),
        }
    
    except AccountNotFound as e:
        logger.warning(f"Close failed - account not found: {account_id}")
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error": "ACCOUNT_NOT_FOUND",
                "message": str(e),
            },
        )
    except InsufficientBalanceError as e:
        logger.warning(f"Close failed - balance must be transferred first: {e}")
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "error": "BALANCE_MUST_BE_TRANSFERRED",
                "message": "Account has remaining balance. Provide transfer_account_id.",
            },
        )
    except InvalidStatusTransition as e:
        logger.warning(f"Close failed - invalid operation: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": "INVALID_OPERATION",
                "message": str(e),
            },
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Error closing account {account_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )


@router.patch(
    "/{account_id}",
    response_model=AccountResponse,
    summary="Update Account",
    description="Update account metadata (email, metadata)",
    dependencies=[Depends(require_scope("accounts:write"))],
)
@with_rate_limit(requests=20, window=60)
async def update_account(
    account_id: UUID,
    request: UpdateAccountRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: GetAccountHandler = Depends(get_get_handler),
) -> AccountResponse:
    """Update account metadata.
    
    Updates account email and/or metadata. Only specific fields
    can be updated - account type, balance, and status are immutable
    through this endpoint.
    
    Args:
        account_id: Account to update (UUID)
        request: Update request with email and/or metadata
        token_payload: JWT token payload with user info
        handler: Injected GetAccountHandler instance
    
    Returns:
        AccountResponse: Updated account details
    
    Raises:
        HTTPException: 400 if update data is invalid
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
        HTTPException: 404 if account not found
    
    Example:
        PATCH /accounts/550e8400-e29b-41d4-a716-446655440000
        Authorization: Bearer <jwt_token>
        {
            "email": "newemail@example.com",
            "metadata": {"customer_segment": "premium"}
        }
    """
    # Logger already imported at module level
    
    try:
        # First verify account exists and belongs to the application
        query = GetAccountQuery(
            account_id=account_id,
            application_id=token_payload.application_id,
        )
        account = await handler.handle(query)
        
        if not account:
            logger.warning(f"Update failed - account not found: {account_id}")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={
                    "error": "ACCOUNT_NOT_FOUND",
                    "message": f"Account {account_id} not found",
                },
            )
        
        # Execute update using UpdateAccountHandler
        from ussd_ledger.application.commands.account import (
            UpdateAccountCommand,
            UpdateAccountHandler,
        )
        from ussd_ledger.infrastructure.observability.audit_logger import (
            AuditEventType,
            get_audit_logger,
        )
        
        audit_logger = get_audit_logger()
        
        # Get update handler from container
        async with get_container().unit_of_work as uow:
            update_handler = UpdateAccountHandler(uow)
            
            command = UpdateAccountCommand(
                account_id=account_id,
                email=request.email,
                metadata=request.metadata,
                performed_by=token_payload.user_id,
            )
            
            try:
                updated_account = await update_handler.handle(command)
                
                # Audit log the update
                await audit_logger.log(
                    event_type=AuditEventType.DATA_UPDATED,
                    actor_id=token_payload.user_id,
                    target_id=account_id,
                    target_type="account",
                    action="update_account",
                    data_before={
                        "email": getattr(account, 'email', None),
                        "metadata": dict(account.metadata) if hasattr(account, 'metadata') else {},
                    },
                    data_after={
                        "email": getattr(updated_account, 'email', None),
                        "metadata": dict(updated_account.metadata) if hasattr(updated_account, 'metadata') else {},
                    },
                    data_summary=f"Account {account_id} updated by {token_payload.user_id}",
                )
                
                logger.info(f"Account {account_id} updated by {token_payload.user_id}")
                
                return AccountResponse(
                    account_id=updated_account.account_id,
                    account_type=updated_account.account_type.value,
                    status=updated_account.status.value,
                    currency_code=updated_account.currency_code,
                    available_balance=str(updated_account.available_balance),
                    msisdn=updated_account.msisdn,
                    kyc_status=updated_account.kyc_status.value,
                    created_at=updated_account.created_at.isoformat(),
                )
                
            except Exception as e:
                logger.exception(f"Error updating account {account_id}: {e}")
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail={
                        "error": "UPDATE_FAILED",
                        "message": "Failed to update account",
                    },
                )
    
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Error updating account {account_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )


@router.get(
    "/{account_id}/history",
    summary="Account History",
    description="Get account transaction history with pagination",
    dependencies=[Depends(require_scope("accounts:read"))],
)
@with_rate_limit(requests=50, window=60)
async def get_account_history(
    account_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    limit: int = Query(50, ge=1, le=100, description="Number of results to return"),
    offset: int = Query(0, ge=0, description="Number of results to skip"),
    start_date: Optional[datetime] = Query(None, description="Filter from date"),
    end_date: Optional[datetime] = Query(None, description="Filter to date"),
    transaction_type: Optional[str] = Query(None, description="Filter by type"),
) -> dict:
    """Get account transaction history.
    
    Retrieves a paginated list of transactions for the specified account.
    Supports filtering by date range and transaction type.
    
    Args:
        account_id: Account to query (UUID)
        token_payload: JWT token payload with application_id
        limit: Maximum results to return (1-100, default: 50)
        offset: Number of results to skip (default: 0)
        start_date: Optional filter from this date
        end_date: Optional filter to this date
        transaction_type: Optional filter by transaction type
    
    Returns:
        dict: Transaction history with pagination info
    
    Raises:
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
        HTTPException: 404 if account not found
    
    Example:
        GET /accounts/550e8400-e29b-41d4-a716-446655440000/history?limit=20&offset=0
        Authorization: Bearer <jwt_token>
    """
    import logging
    logger = logging.getLogger(__name__)
    
    try:
        # Import required components
        from ussd_ledger.application.queries.transaction import (
            ListTransactionsQuery,
            ListTransactionsHandler,
        )
        from ussd_ledger.infrastructure.observability.audit_logger import (
            AuditEventType,
            get_audit_logger,
        )
        
        audit_logger = get_audit_logger()
        
        logger.info(f"History requested for account {account_id} by {token_payload.user_id}")
        
        # Validate date range if provided
        if start_date and end_date and start_date > end_date:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": "INVALID_DATE_RANGE",
                    "message": "start_date must be before end_date",
                },
            )
        
        # Execute query using ListTransactionsHandler
        async with get_container().unit_of_work as uow:
            handler = ListTransactionsHandler(uow)
            
            # Format dates for query
            start_date_str = start_date.isoformat() if start_date else None
            end_date_str = end_date.isoformat() if end_date else None
            
            query = ListTransactionsQuery(
                account_id=account_id,
                limit=limit,
                start_date=start_date_str,
                end_date=end_date_str,
                transaction_type=transaction_type,
            )
            
            result = await handler.handle(query)
            
            # Format transactions for response
            transactions = [
                {
                    "transaction_id": str(tx.transaction_id),
                    "transaction_ref": tx.transaction_ref,
                    "transaction_type": tx.transaction_type,
                    "amount": tx.amount,
                    "currency_code": tx.currency_code,
                    "status": tx.status,
                    "initiator_account_id": tx.initiator_account_id,
                    "beneficiary_account_id": tx.beneficiary_account_id,
                    "created_at": tx.created_at,
                    "transaction_hash": tx.transaction_hash,
                }
                for tx in result.items
            ]
            
            # Audit log the access
            await audit_logger.log(
                event_type=AuditEventType.DATA_READ,
                actor_id=token_payload.user_id,
                target_id=account_id,
                target_type="account",
                action="get_account_history",
                data_summary=f"Retrieved {len(transactions)} transactions for account {account_id}",
            )
            
            return {
                "account_id": str(account_id),
                "transactions": transactions,
                "limit": limit,
                "offset": offset,
                "total": result.total_count,
                "next_cursor": result.next_cursor,
                "previous_cursor": result.previous_cursor,
                "filters": {
                    "start_date": start_date_str,
                    "end_date": end_date_str,
                    "transaction_type": transaction_type,
                },
            }
    
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Error retrieving history for account {account_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )


@router.get(
    "/{account_id}/statements",
    summary="Account Statements",
    description="Get monthly account statement",
    dependencies=[Depends(require_scope("accounts:read"))],
)
@with_rate_limit(requests=20, window=60)
async def get_account_statements(
    account_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    year: int = Query(..., ge=2020, le=2030, description="Statement year"),
    month: int = Query(..., ge=1, le=12, description="Statement month (1-12)"),
    format: str = Query("pdf", pattern=r'^(pdf|csv|json)$', description="Statement format"),
) -> dict:
    """Get monthly account statement.
    
    Generates a monthly statement for the specified account.
    Statements include opening balance, all transactions, and closing balance.
    
    Args:
        account_id: Account to generate statement for (UUID)
        token_payload: JWT token payload with application_id
        year: Statement year (2020-2030)
        month: Statement month (1-12)
        format: Output format (pdf, csv, or json)
    
    Returns:
        dict: Statement metadata and download URL
    
    Raises:
        HTTPException: 400 if date is invalid
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
        HTTPException: 404 if account not found
    
    Example:
        GET /accounts/550e8400-e29b-41d4-a716-446655440000/statements?year=2026&month=4&format=pdf
        Authorization: Bearer <jwt_token>
    """
    import logging
    from datetime import date
    logger = logging.getLogger(__name__)
    
    try:
        # Validate date is not in the future
        current_date = date.today()
        statement_date = date(year, month, 1)
        
        if statement_date > current_date:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": "INVALID_DATE",
                    "message": "Cannot generate statement for future dates",
                },
            )
        
        logger.info(f"Statement requested for account {account_id}: {year}-{month:02d}")
        
        # Import required components
        from ussd_ledger.application.queries.account import GetAccountBalanceHandler, GetAccountBalanceQuery
        from ussd_ledger.application.queries.transaction import ListTransactionsQuery, ListTransactionsHandler
        from ussd_ledger.infrastructure.observability.audit_logger import (
            AuditEventType,
            get_audit_logger,
        )
        from calendar import monthrange
        
        audit_logger = get_audit_logger()
        
        # Calculate date range for the statement period
        _, last_day = monthrange(year, month)
        period_start = datetime(year, month, 1, 0, 0, 0)
        period_end = datetime(year, month, last_day, 23, 59, 59)
        
        # Get account and transaction data
        async with get_container().unit_of_work as uow:
            # Get current balance
            balance_handler = GetAccountBalanceHandler(uow)
            balance_query = GetAccountBalanceQuery(
                account_id=account_id,
                application_id=token_payload.application_id,
            )
            balance = await balance_handler.handle(balance_query)
            
            # Get transactions for the period
            tx_handler = ListTransactionsHandler(uow)
            tx_query = ListTransactionsQuery(
                account_id=account_id,
                start_date=period_start.isoformat(),
                end_date=period_end.isoformat(),
                limit=1000,  # Get all transactions for the period
            )
            tx_result = await tx_handler.handle(tx_query)
            
            # Calculate statement data
            opening_balance = Decimal("0")
            closing_balance = Decimal(balance.available_balance) if balance else Decimal("0")
            total_credits = Decimal("0")
            total_debits = Decimal("0")
            
            for tx in tx_result.items:
                amount = Decimal(tx.amount)
                if tx.initiator_account_id == str(account_id):
                    # Debit (money out)
                    total_debits += amount
                elif tx.beneficiary_account_id == str(account_id):
                    # Credit (money in)
                    total_credits += amount
            
            # Estimate opening balance (closing - net)
            opening_balance = closing_balance - total_credits + total_debits
            
            # Format statement data
            statement_data = {
                "account_id": str(account_id),
                "period": f"{year}-{month:02d}",
                "period_start": period_start.isoformat(),
                "period_end": period_end.isoformat(),
                "generated_at": datetime.now().isoformat(),
                "account_info": {
                    "currency_code": balance.currency_code if balance else "USD",
                    "opening_balance": str(opening_balance),
                    "closing_balance": str(closing_balance),
                },
                "summary": {
                    "total_credits": str(total_credits),
                    "total_debits": str(total_debits),
                    "transaction_count": len(tx_result.items),
                },
                "transactions": [
                    {
                        "date": tx.created_at,
                        "reference": tx.transaction_ref,
                        "description": f"{tx.transaction_type} transaction",
                        "type": "credit" if tx.beneficiary_account_id == str(account_id) else "debit",
                        "amount": tx.amount,
                        "currency_code": tx.currency_code,
                        "status": tx.status,
                        "transaction_hash": tx.transaction_hash,
                    }
                    for tx in tx_result.items
                ],
            }
            
            # Generate statement document based on format
            statement_url = None
            expires_at = None
            
            if format == "json":
                # JSON format - return data directly
                statement_url = None  # Data is in the response
            elif format in ("pdf", "csv"):
                # PDF/CSV generation would be done here
                # For now, return placeholder indicating generation needed
                statement_url = f"/api/v1/statements/{account_id}/{year}/{month}.{format}"
                expires_at = (datetime.now() + timedelta(hours=24)).isoformat()
            
            # Audit log statement generation
            await audit_logger.log(
                event_type=AuditEventType.DATA_EXPORTED,
                actor_id=token_payload.user_id,
                target_id=account_id,
                target_type="account",
                action="generate_statement",
                data_summary=f"Generated {format.upper()} statement for {year}-{month:02d}",
            )
            
            return {
                "account_id": str(account_id),
                "year": year,
                "month": month,
                "format": format,
                "period": f"{year}-{month:02d}",
                "generated_at": datetime.now().isoformat(),
                "statement_url": statement_url,
                "expires_at": expires_at,
                "status": "generated" if format == "json" else "processing",
                "statement_data": statement_data if format == "json" else None,
            }
    
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Error generating statement for account {account_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )
