"""
Ledger API routes with JWT authentication.

This module provides ledger/transaction management endpoints with JWT authentication,
including creating transactions, retrieving transaction details, and listing transactions.

Security:
    - JWT authentication required on all endpoints
    - Scope-based permissions
    - Row-level security (RLS) via application_id from JWT
    - Idempotency key support for safe retries
    
Example:
    >>> from fastapi import FastAPI
    >>> from ussd_ledger.interfaces.api.routes import ledger
    >>> app = FastAPI()
    >>> app.include_router(ledger.router, prefix="/ledger")
"""

import logging
from datetime import datetime
from decimal import Decimal
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator

from ussd_ledger.application.commands.transaction import (
    SubmitTransactionCommand,
    SubmitTransactionHandler,
)
from ussd_ledger.application.queries.transaction import (
    GetTransactionHandler,
    GetTransactionQuery,
    ListTransactionsHandler,
    ListTransactionsQuery,
)
from ussd_ledger.domain.exceptions import (
    AccountNotFound,
    InsufficientBalanceError,
    InvalidTransactionError,
    TransactionNotFound,
)
from ussd_ledger.domain.transaction.entity import TransactionType
from ussd_ledger.infrastructure.security.auth import (
    AuthScope,
    TokenPayload,
    require_scope,
)
from ussd_ledger.interfaces.api.dependencies import Container, get_container
from ussd_ledger.interfaces.api.middleware.auth import RequireAuth
from ussd_ledger.interfaces.api.middleware.security_bundle import with_rate_limit

# Configure module logger
logger = logging.getLogger(__name__)

router = APIRouter(tags=["Ledger"])


class CreateTransactionRequest(BaseModel):
    """Create transaction request.
    
    Attributes:
        idempotency_key: Unique key for idempotent requests (min 32 chars)
        transaction_type: Type of transaction (DEPOSIT, WITHDRAWAL, TRANSFER, etc.)
        initiator_account_id: Source account UUID
        beneficiary_account_id: Destination account UUID (optional for some types)
        amount: Transaction amount as decimal string
        currency_code: ISO 4217 currency code (default: USD)
        payload: Additional transaction metadata
        session_id: Optional USSD session ID for tracking
        application_id: Deprecated - now taken from JWT token
        msisdn: Optional phone number for the transaction
    
    Example:
        {
            "idempotency_key": "txn_1234567890abcdef1234567890abcdef",
            "transaction_type": "TRANSFER",
            "initiator_account_id": "550e8400-e29b-41d4-a716-446655440000",
            "beneficiary_account_id": "660f9511-f30c-52e5-b827-557766551111",
            "amount": "100.00",
            "currency_code": "USD"
        }
    """
    
    idempotency_key: str = Field(..., min_length=32, max_length=64, description="Unique idempotency key")
    transaction_type: TransactionType
    initiator_account_id: UUID
    beneficiary_account_id: Optional[UUID] = None
    amount: str = Field(..., pattern=r'^\d+(\.\d{1,2})?$', description="Amount as decimal string")
    currency_code: str = Field(default="USD", pattern=r'^[A-Z]{3}$', description="ISO 4217 currency code")
    payload: dict = Field(default_factory=dict)
    session_id: Optional[str] = Field(None, max_length=100)
    application_id: Optional[UUID] = Field(None, description="Deprecated - use JWT instead")
    msisdn: Optional[str] = Field(None, pattern=r'^\+[1-9]\d{7,14}$')
    
    @field_validator('amount')
    @classmethod
    def validate_amount_positive(cls, v: str) -> str:
        """Validate amount is positive."""
        if Decimal(v) <= 0:
            raise ValueError("Amount must be greater than 0")
        if Decimal(v) > Decimal('999999999.99'):
            raise ValueError("Amount exceeds maximum allowed")
        return v
    
    @field_validator('payload')
    @classmethod
    def validate_payload(cls, v: dict) -> dict:
        """Validate payload size."""
        if len(str(v)) > 10000:
            raise ValueError("Payload too large (max 10KB)")
        return v


class TransactionResponse(BaseModel):
    """Transaction response model.
    
    Attributes:
        transaction_id: Unique transaction identifier
        transaction_ref: Human-readable reference number
        transaction_type: Type of transaction
        amount: Transaction amount as string
        currency_code: Transaction currency
        status: Transaction status (PENDING, COMPLETED, FAILED, REVERSED)
        initiator_account_id: Source account ID
        beneficiary_account_id: Destination account ID
        transaction_hash: Blockchain hash for immutability
        created_at: Transaction timestamp (ISO format)
    """
    
    transaction_id: UUID
    transaction_ref: str
    transaction_type: str
    amount: str
    currency_code: str
    status: str
    initiator_account_id: Optional[str]
    beneficiary_account_id: Optional[str]
    transaction_hash: Optional[str]
    created_at: str
    
    class Config:
        json_schema_extra = {
            "example": {
                "transaction_id": "550e8400-e29b-41d4-a716-446655440000",
                "transaction_ref": "TXN-20260408-ABC123",
                "transaction_type": "TRANSFER",
                "amount": "100.00",
                "currency_code": "USD",
                "status": "COMPLETED",
                "initiator_account_id": "550e8400-e29b-41d4-a716-446655440001",
                "beneficiary_account_id": "550e8400-e29b-41d4-a716-446655440002",
                "transaction_hash": "0xabc123...",
                "created_at": "2026-04-08T12:00:00Z"
            }
        }


class TransactionListItem(BaseModel):
    """Transaction list item."""
    
    transaction_id: str
    transaction_ref: str
    transaction_type: str
    amount: str
    currency_code: str
    status: str


class TransactionListResponse(BaseModel):
    """Transaction list response model.
    
    Attributes:
        items: List of transaction items
        total_count: Total number of transactions
        cursor: Pagination cursor for next page
    """
    
    items: list[TransactionListItem]
    total_count: int
    cursor: Optional[str] = None


def get_submit_handler(container: Container = Depends(get_container)) -> SubmitTransactionHandler:
    """Get submit transaction handler."""
    return container.submit_transaction_handler


def get_get_handler(container: Container = Depends(get_container)) -> GetTransactionHandler:
    """Get get transaction handler."""
    return container.get_transaction_handler


def get_list_handler(container: Container = Depends(get_container)) -> ListTransactionsHandler:
    """Get list transactions handler."""
    return container.list_transactions_handler


@router.post(
    "/entries", 
    response_model=TransactionResponse, 
    status_code=status.HTTP_201_CREATED,
    summary="Create Transaction",
    description="Create a new ledger transaction",
    dependencies=[Depends(RequireAuth), Depends(require_scope(AuthScope.WRITE_TRANSACTIONS))],
)
@with_rate_limit(requests=100, window=60)
async def create_transaction(
    request: CreateTransactionRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: SubmitTransactionHandler = Depends(get_submit_handler),
) -> TransactionResponse:
    """Create new ledger entry (transaction).
    
    Creates a new transaction in the ledger. All transactions are immutable
    once created. Use the idempotency key to prevent duplicate submissions.
    
    Args:
        request: Transaction creation request
        token_payload: JWT token payload with application_id
        handler: Injected SubmitTransactionHandler instance
    
    Returns:
        TransactionResponse: Created transaction details
    
    Raises:
        HTTPException: 400 if validation fails
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
        HTTPException: 404 if account not found
        HTTPException: 409 if duplicate idempotency key
        HTTPException: 422 if insufficient funds
    
    Example:
        POST /ledger/entries
        Authorization: Bearer <jwt_token>
        {
            "idempotency_key": "txn_1234567890abcdef",
            "transaction_type": "TRANSFER",
            "initiator_account_id": "550e8400-e29b-41d4-a716-446655440000",
            "beneficiary_account_id": "550e8400-e29b-41d4-a716-446655440001",
            "amount": "100.00",
            "currency_code": "USD"
        }
    """
    try:
        # Validate amount is positive
        amount = Decimal(request.amount)
        if amount <= 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": "INVALID_AMOUNT",
                    "message": "Amount must be greater than 0",
                },
            )
        
        # Use application_id from JWT token, not request body (security)
        application_id = token_payload.application_id
        
        command = SubmitTransactionCommand(
            idempotency_key=request.idempotency_key,
            transaction_type=request.transaction_type,
            initiator_account_id=request.initiator_account_id,
            beneficiary_account_id=request.beneficiary_account_id,
            amount=amount,
            currency_code=request.currency_code,
            payload=request.payload,
            session_id=request.session_id,
            application_id=application_id,
            msisdn=request.msisdn,
        )
        
        transaction = await handler.handle(command)
        
        logger.info(f"Transaction created: {transaction.transaction_id} for app: {application_id}")
        
        return TransactionResponse(
            transaction_id=transaction.transaction_id,
            transaction_ref=transaction.transaction_ref,
            transaction_type=transaction.transaction_type.value,
            amount=str(transaction.amount),
            currency_code=transaction.currency_code,
            status=transaction.status.value,
            initiator_account_id=str(transaction.initiator_account_id) if transaction.initiator_account_id else None,
            beneficiary_account_id=str(transaction.beneficiary_account_id) if transaction.beneficiary_account_id else None,
            transaction_hash=transaction.transaction_hash,
            created_at=transaction.created_at.isoformat(),
        )
    
    except AccountNotFound as e:
        logger.warning(f"Transaction failed - account not found: {e}")
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error": "ACCOUNT_NOT_FOUND",
                "message": str(e),
            },
        )
    except InsufficientBalanceError as e:
        logger.warning(f"Transaction failed - insufficient funds: {e}")
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "error": "INSUFFICIENT_FUNDS",
                "message": str(e),
            },
        )
    except InvalidTransactionError as e:
        logger.warning(f"Transaction failed - invalid operation: {e}")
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
        logger.exception(f"Unexpected error creating transaction: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )


@router.get(
    "/entries/{transaction_id}", 
    response_model=TransactionResponse,
    summary="Get Transaction",
    description="Get transaction details by ID",
    dependencies=[Depends(RequireAuth), Depends(require_scope(AuthScope.READ_TRANSACTIONS))],
)
@with_rate_limit(requests=200, window=60)
async def get_transaction(
    transaction_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: GetTransactionHandler = Depends(get_get_handler),
) -> TransactionResponse:
    """Get transaction by ID.
    
    Retrieves transaction details for the specified transaction ID.
    Only returns transactions belonging to the authenticated application.
    
    Args:
        transaction_id: Unique transaction identifier (UUID)
        token_payload: JWT token payload with application_id
        handler: Injected GetTransactionHandler instance
    
    Returns:
        TransactionResponse: Transaction details
    
    Raises:
        HTTPException: 404 if transaction not found
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
    
    Example:
        GET /ledger/entries/550e8400-e29b-41d4-a716-446655440000
        Authorization: Bearer <jwt_token>
    """
    try:
        # Enforce RLS - only allow access to transactions in user's application
        query = GetTransactionQuery(
            transaction_id=transaction_id,
            application_id=token_payload.application_id,
        )
        transaction = await handler.handle(query)
        
        if not transaction:
            logger.warning(f"Transaction not found: {transaction_id} for app: {token_payload.application_id}")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={
                    "error": "TRANSACTION_NOT_FOUND",
                    "message": f"Transaction {transaction_id} not found",
                    "transaction_id": str(transaction_id),
                },
            )
        
        return TransactionResponse(
            transaction_id=transaction.transaction_id,
            transaction_ref=transaction.transaction_ref,
            transaction_type=transaction.transaction_type.value,
            amount=str(transaction.amount),
            currency_code=transaction.currency_code,
            status=transaction.status.value,
            initiator_account_id=str(transaction.initiator_account_id) if transaction.initiator_account_id else None,
            beneficiary_account_id=str(transaction.beneficiary_account_id) if transaction.beneficiary_account_id else None,
            transaction_hash=transaction.transaction_hash,
            created_at=transaction.created_at.isoformat(),
        )
    
    except TransactionNotFound as e:
        logger.warning(f"Transaction not found: {e}")
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error": "TRANSACTION_NOT_FOUND",
                "message": str(e),
            },
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Error retrieving transaction {transaction_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )


@router.get(
    "/entries", 
    response_model=TransactionListResponse,
    summary="List Transactions",
    description="List transactions for an account with pagination",
    dependencies=[Depends(RequireAuth), Depends(require_scope(AuthScope.READ_TRANSACTIONS))],
)
@with_rate_limit(requests=100, window=60)
async def list_transactions(
    account_id: UUID,
    cursor: Optional[str] = Query(None, description="Pagination cursor"),
    limit: int = Query(50, ge=1, le=100, description="Number of results to return"),
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: ListTransactionsHandler = Depends(get_list_handler),
) -> TransactionListResponse:
    """List transactions for account.
    
    Retrieves a paginated list of transactions for the specified account.
    Only returns transactions belonging to the authenticated application.
    
    Args:
        account_id: Account identifier to filter transactions
        cursor: Optional pagination cursor for next page
        limit: Maximum number of results (1-100, default: 50)
        token_payload: JWT token payload with application_id
        handler: Injected ListTransactionsHandler instance
    
    Returns:
        TransactionListResponse: Paginated list of transactions
    
    Raises:
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
        HTTPException: 404 if account not found
        HTTPException: 422 if query parameters are invalid
    
    Example:
        GET /ledger/entries?account_id=550e8400-e29b-41d4-a716-446655440000&limit=20
        Authorization: Bearer <jwt_token>
    """
    try:
        # Enforce RLS - only allow access to transactions in user's application
        query = ListTransactionsQuery(
            account_id=account_id,
            cursor=cursor,
            limit=limit,
            application_id=token_payload.application_id,
        )
        
        result = await handler.handle(query)
        
        logger.debug(f"Listed {len(result.items)} transactions for account: {account_id}")
        
        return TransactionListResponse(
            items=[
                TransactionListItem(
                    transaction_id=str(tx.transaction_id),
                    transaction_ref=tx.transaction_ref,
                    transaction_type=tx.transaction_type.value if hasattr(tx.transaction_type, 'value') else str(tx.transaction_type),
                    amount=str(tx.amount),
                    currency_code=tx.currency_code,
                    status=tx.status.value if hasattr(tx.status, 'value') else str(tx.status),
                )
                for tx in result.items
            ],
            total_count=result.total_count,
            cursor=result.cursor if hasattr(result, 'cursor') else None,
        )
    
    except AccountNotFound as e:
        logger.warning(f"List transactions failed - account not found: {e}")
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
        logger.exception(f"Error listing transactions for account {account_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )
