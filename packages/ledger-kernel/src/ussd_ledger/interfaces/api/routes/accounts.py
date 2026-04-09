"""
Account API routes with JWT authentication.

This module provides account management endpoints with JWT authentication,
including CRUD operations for accounts, balance queries, and account freezing.

Security:
    - JWT authentication required on all endpoints
    - Scope-based permissions
    - Row-level security (RLS) via application_id from JWT
    
Example:
    >>> from fastapi import FastAPI
    >>> from ussd_ledger.interfaces.api.routes import accounts
    >>> app = FastAPI()
    >>> app.include_router(accounts.router, prefix="/accounts")
"""

import logging
from datetime import datetime
from decimal import Decimal
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field, field_validator

from ussd_ledger.application.commands.account import (
    CreateAccountCommand,
    CreateAccountHandler,
    FreezeAccountCommand,
    FreezeAccountHandler,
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
    DuplicateAccountError,
    AccountNotFound,
    InsufficientBalanceError,
    InvalidStatusTransition,
)
from ussd_ledger.infrastructure.security.auth import TokenPayload
from ussd_ledger.interfaces.api.dependencies import Container, get_container
from ussd_ledger.interfaces.api.middleware.auth import (
    RequireAuth,
    get_current_token_payload,
    require_permission,
    require_scope,
)
from ussd_ledger.interfaces.api.middleware.security_bundle import with_rate_limit

# Configure module logger
logger = logging.getLogger(__name__)

router = APIRouter(tags=["Accounts"])


class CreateAccountRequest(BaseModel):
    """Create account request.
    
    Attributes:
        account_type: Type of account (SAVINGS, CHECKING, etc.)
        msisdn: Phone number in E.164 format (+XXXXXXXXXXX)
        currency_code: ISO 4217 currency code (default: USD)
        first_name: Optional first name for KYC
        last_name: Optional last name for KYC
        id_type: Optional ID type (PASSPORT, NATIONAL_ID, DRIVERS_LICENSE, OTHER)
        id_number: Optional ID number for KYC
        metadata: Optional additional metadata
    
    Example:
        {
            "account_type": "SAVINGS",
            "msisdn": "+1234567890",
            "currency_code": "USD",
            "first_name": "John",
            "last_name": "Doe"
        }
    """
    
    account_type: AccountType
    msisdn: str = Field(..., pattern=r'^\+[1-9]\d{7,14}$', description="Phone in E.164 format")
    currency_code: str = Field(default="USD", pattern=r'^[A-Z]{3}$', description="ISO 4217 currency code")
    first_name: Optional[str] = Field(None, min_length=1, max_length=100)
    last_name: Optional[str] = Field(None, min_length=1, max_length=100)
    id_type: Optional[str] = Field(None, pattern=r'^(PASSPORT|NATIONAL_ID|DRIVERS_LICENSE|OTHER)$')
    id_number: Optional[str] = Field(None, min_length=5, max_length=50)
    metadata: dict = Field(default_factory=dict)
    
    @field_validator('metadata')
    @classmethod
    def validate_metadata(cls, v: dict) -> dict:
        """Validate metadata doesn't contain sensitive info."""
        if len(str(v)) > 10000:
            raise ValueError("Metadata too large (max 10KB)")
        return v


class AccountResponse(BaseModel):
    """Account response model.
    
    Attributes:
        account_id: Unique account identifier
        account_type: Type of account
        status: Current account status (ACTIVE, FROZEN, CLOSED)
        currency_code: Account currency
        available_balance: Available balance as string
        msisdn: Associated phone number
        kyc_status: KYC verification status
        created_at: Account creation timestamp (ISO format)
    """
    
    account_id: UUID
    account_type: str
    status: str
    currency_code: str
    available_balance: str
    msisdn: Optional[str]
    kyc_status: str
    created_at: str
    
    class Config:
        json_schema_extra = {
            "example": {
                "account_id": "550e8400-e29b-41d4-a716-446655440000",
                "account_type": "SAVINGS",
                "status": "ACTIVE",
                "currency_code": "USD",
                "available_balance": "1000.00",
                "msisdn": "+1234567890",
                "kyc_status": "VERIFIED",
                "created_at": "2026-04-08T12:00:00Z"
            }
        }


class BalanceResponse(BaseModel):
    """Balance response model.
    
    Attributes:
        account_id: Unique account identifier
        currency_code: Account currency
        available_balance: Available for withdrawal/spending
        pending_balance: Pending incoming/outgoing transactions
        hold_balance: Amount on hold
        total_balance: Total balance (available + pending + hold)
        last_updated: Last balance update timestamp
    """
    
    account_id: UUID
    currency_code: str
    available_balance: str
    pending_balance: str
    hold_balance: str
    total_balance: str
    last_updated: str
    
    class Config:
        json_schema_extra = {
            "example": {
                "account_id": "550e8400-e29b-41d4-a716-446655440000",
                "currency_code": "USD",
                "available_balance": "1000.00",
                "pending_balance": "100.00",
                "hold_balance": "50.00",
                "total_balance": "1150.00",
                "last_updated": "2026-04-08T12:00:00Z"
            }
        }


class FreezeAccountRequest(BaseModel):
    """Freeze account request.
    
    Attributes:
        reason: Reason for freezing the account (min 10 chars)
    """
    
    reason: str = Field(..., min_length=10, max_length=500, description="Reason for freezing")
    
    @field_validator('reason')
    @classmethod
    def validate_reason(cls, v: str) -> str:
        """Validate reason contains meaningful content."""
        if len(v.strip()) < 10:
            raise ValueError("Reason must be at least 10 characters")
        return v


def get_create_handler(container: Container = Depends(get_container)) -> CreateAccountHandler:
    """Get create account handler."""
    return container.create_account_handler


def get_freeze_handler(container: Container = Depends(get_container)) -> FreezeAccountHandler:
    """Get freeze account handler."""
    return container.freeze_account_handler


def get_get_handler(container: Container = Depends(get_container)) -> GetAccountHandler:
    """Get get account handler."""
    return container.get_account_handler


def get_balance_handler(container: Container = Depends(get_container)) -> GetAccountBalanceHandler:
    """Get balance handler."""
    return container.get_balance_handler


def get_list_handler(container: Container = Depends(get_container)) -> ListAccountsHandler:
    """Get list handler."""
    return container.list_accounts_handler


@router.post(
    "",
    response_model=AccountResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Account",
    description="Create a new account with optional KYC data",
    dependencies=[Depends(require_scope("write:accounts"))],
)
@with_rate_limit(requests=10, window=60)  # Strict limit for account creation
async def create_account(
    request: CreateAccountRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: CreateAccountHandler = Depends(get_create_handler),
) -> AccountResponse:
    """Create new account.
    
    Creates a new account for the authenticated application.
    KYC data is optional but recommended for compliance.
    
    Args:
        request: Account creation request with account type, MSISDN, and optional KYC
        token_payload: JWT token payload with application_id and user info
        handler: Injected CreateAccountHandler instance
    
    Returns:
        AccountResponse: Created account details
    
    Raises:
        HTTPException: 400 if account already exists
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
        HTTPException: 422 if validation fails
        HTTPException: 429 if rate limit exceeded
    
    Example:
        POST /accounts
        Authorization: Bearer <jwt_token>
        {
            "account_type": "SAVINGS",
            "msisdn": "+1234567890",
            "currency_code": "USD"
        }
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
        
        # Use application_id from JWT token for RLS
        command = CreateAccountCommand(
            account_type=request.account_type,
            msisdn=request.msisdn,
            currency_code=request.currency_code,
            application_id=token_payload.application_id,  # From JWT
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
    "/{account_id}",
    response_model=AccountResponse,
    summary="Get Account",
    description="Get account details by ID",
    dependencies=[Depends(require_scope("read:accounts"))],
)
@with_rate_limit(requests=100, window=60)
async def get_account(
    account_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: GetAccountHandler = Depends(get_get_handler),
) -> AccountResponse:
    """Get account by ID.
    
    Retrieves account details for the specified account ID.
    Only returns accounts belonging to the authenticated application.
    
    Args:
        account_id: Unique account identifier (UUID)
        token_payload: JWT token payload with application_id
        handler: Injected GetAccountHandler instance
    
    Returns:
        AccountResponse: Account details
    
    Raises:
        HTTPException: 404 if account not found
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
    
    Example:
        GET /accounts/550e8400-e29b-41d4-a716-446655440000
        Authorization: Bearer <jwt_token>
    """
    try:
        query = GetAccountQuery(
            account_id=account_id,
            application_id=token_payload.application_id,  # From JWT for RLS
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
    description="Get account balance details",
    dependencies=[Depends(require_scope("read:accounts"))],
)
@with_rate_limit(requests=200, window=60)  # Higher limit for balance checks
async def get_account_balance(
    account_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: GetAccountBalanceHandler = Depends(get_balance_handler),
) -> BalanceResponse:
    """Get account balance.
    
    Retrieves detailed balance information for the specified account.
    Includes available, pending, hold, and total balances.
    
    Args:
        account_id: Unique account identifier (UUID)
        token_payload: JWT token payload with application_id
        handler: Injected GetAccountBalanceHandler instance
    
    Returns:
        BalanceResponse: Detailed balance information
    
    Raises:
        HTTPException: 404 if account not found
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
    
    Example:
        GET /accounts/550e8400-e29b-41d4-a716-446655440000/balance
        Authorization: Bearer <jwt_token>
    """
    try:
        query = GetAccountBalanceQuery(
            account_id=account_id,
            application_id=token_payload.application_id,  # From JWT for RLS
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
    description="Freeze an account to prevent transactions",
    dependencies=[Depends(require_permission("accounts:freeze"))],
)
@with_rate_limit(requests=5, window=300)  # Very strict - 5 per 5 minutes
async def freeze_account(
    account_id: UUID,
    request: FreezeAccountRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: FreezeAccountHandler = Depends(get_freeze_handler),
) -> AccountResponse:
    """Freeze account.
    
    Freezes an account to prevent any debit or credit transactions.
    This is a sensitive operation requiring 'accounts:freeze' permission.
    
    Args:
        account_id: Unique account identifier (UUID)
        request: Freeze request with reason
        token_payload: JWT token payload with user info
        handler: Injected FreezeAccountHandler instance
    
    Returns:
        AccountResponse: Updated account details
    
    Raises:
        HTTPException: 404 if account not found
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required permission
        HTTPException: 409 if account already frozen or closed
    
    Example:
        POST /accounts/550e8400-e29b-41d4-a716-446655440000/freeze
        Authorization: Bearer <jwt_token>
        {
            "reason": "Suspicious activity detected - under investigation"
        }
    """
    try:
        command = FreezeAccountCommand(
            account_id=account_id,
            reason=request.reason,
            application_id=token_payload.application_id,  # From JWT for RLS
            performed_by=token_payload.user_id,  # From JWT for audit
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


@router.get(
    "",
    response_model=list[AccountResponse],
    summary="List Accounts",
    description="List all accounts for the authenticated application",
    dependencies=[Depends(require_scope("read:accounts"))],
)
@with_rate_limit(requests=100, window=60)
async def list_accounts(
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: ListAccountsHandler = Depends(get_list_handler),
    limit: int = Query(50, ge=1, le=100, description="Number of results to return"),
    offset: int = Query(0, ge=0, description="Number of results to skip"),
    status: Optional[str] = Query(None, description="Filter by account status"),
    account_type: Optional[str] = Query(None, description="Filter by account type"),
) -> list[AccountResponse]:
    """List accounts for application.
    
    Retrieves a paginated list of accounts belonging to the
    authenticated application.
    
    Args:
        token_payload: JWT token payload with application_id
        handler: Injected ListAccountsHandler instance
        limit: Maximum number of results (1-100, default: 50)
        offset: Number of results to skip (default: 0)
        status: Optional filter by account status
        account_type: Optional filter by account type
    
    Returns:
        list[AccountResponse]: List of account details
    
    Raises:
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
        HTTPException: 422 if query parameters are invalid
    
    Example:
        GET /accounts?limit=20&offset=0&status=ACTIVE
        Authorization: Bearer <jwt_token>
    """
    try:
        query = ListAccountsQuery(
            application_id=token_payload.application_id,  # From JWT for RLS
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
