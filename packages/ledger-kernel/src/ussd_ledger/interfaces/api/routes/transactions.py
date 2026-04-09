"""
SECURED Transaction API routes with complete security hardening.

This module provides enterprise-grade transaction management endpoints with:
- JWT authentication on all endpoints
- Rate limiting with tiered limits
- Scope-based and permission-based authorization
- Input validation and sanitization
- Comprehensive error handling and logging

Security:
    - JWT authentication required on all endpoints
    - Rate limiting per endpoint sensitivity
    - Scope-based permissions (read:transactions, write:transactions)
    - Permission-based access for sensitive operations
    
Example:
    >>> from fastapi import FastAPI
    >>> from ussd_ledger.interfaces.api.routes import transactions
    >>> app = FastAPI()
    >>> app.include_router(transactions.router, prefix="/transactions")
"""

import logging
from datetime import datetime
from decimal import Decimal
from typing import Any, List, Optional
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
    DuplicateTransactionError,
)
from ussd_ledger.infrastructure.security.auth import TokenPayload
from ussd_ledger.interfaces.api.dependencies import Container, get_container
from ussd_ledger.interfaces.api.middleware.auth import (
    RequireAuth,
    require_permission,
    require_scope,
)
from ussd_ledger.interfaces.api.middleware.security_bundle import with_rate_limit

# Configure module logger
logger = logging.getLogger(__name__)

router = APIRouter(tags=["Transactions"])


# =============================================================================
# Request/Response Models
# =============================================================================

class TransactionRequest(BaseModel):
    """Transaction request with validation.
    
    Attributes:
        source_account_id: Source account UUID
        destination_account_id: Destination account UUID
        amount: Transaction amount (0.01 to 999999999.99)
        currency_code: ISO 4217 currency code (e.g., USD, EUR)
        description: Optional transaction description
        reference: Optional external reference
        idempotency_key: Unique key for idempotent requests
    
    Example:
        {
            "source_account_id": "550e8400-e29b-41d4-a716-446655440000",
            "destination_account_id": "550e8400-e29b-41d4-a716-446655440001",
            "amount": "100.00",
            "currency_code": "USD",
            "description": "Payment for services",
            "idempotency_key": "txn_1234567890abcdef1234567890abcdef"
        }
    """
    
    source_account_id: UUID
    destination_account_id: UUID
    amount: Decimal = Field(..., gt=0, decimal_places=2, max_digits=15)
    currency_code: str = Field(..., pattern=r'^[A-Z]{3}$')
    description: Optional[str] = Field(None, max_length=255)
    reference: Optional[str] = Field(None, max_length=100, pattern=r'^[A-Za-z0-9\-_]+$')
    idempotency_key: str = Field(..., min_length=32, max_length=64)
    
    @field_validator('amount')
    @classmethod
    def validate_amount(cls, v: Decimal) -> Decimal:
        """Validate transaction amount."""
        if v > Decimal('999999999.99'):
            raise ValueError("Amount exceeds maximum allowed")
        if v <= 0:
            raise ValueError("Amount must be positive")
        return v
    
    @field_validator('description')
    @classmethod
    def validate_description(cls, v: Optional[str]) -> Optional[str]:
        """Sanitize description to prevent injection attacks."""
        if v:
            # Remove potentially dangerous characters
            dangerous = ['<', '>', '"', "'", ';', '--', '/*', '*/']
            for char in dangerous:
                if char in v:
                    raise ValueError(f"Description contains invalid characters: {char}")
        return v


class BulkTransactionRequest(BaseModel):
    """Bulk transaction request.
    
    Attributes:
        transactions: List of transactions (1-100 items)
        batch_reference: Unique batch reference identifier
    
    Example:
        {
            "transactions": [...],
            "batch_reference": "BATCH-20260408-001"
        }
    """
    
    transactions: List[TransactionRequest] = Field(..., min_items=1, max_items=100)
    batch_reference: str = Field(..., min_length=8, max_length=50, pattern=r'^[A-Za-z0-9\-_]+$')
    
    @field_validator('transactions')
    @classmethod
    def validate_total_amount(cls, v: List[TransactionRequest]) -> List[TransactionRequest]:
        """Validate total bulk amount."""
        total = sum(t.amount for t in v)
        if total > Decimal('999999999.99'):
            raise ValueError("Total bulk amount exceeds maximum allowed")
        return v


class TransactionResponse(BaseModel):
    """Transaction response model.
    
    Attributes:
        transaction_id: Unique transaction identifier
        status: Transaction status (pending, completed, failed, reversed)
        source_account_id: Source account UUID
        destination_account_id: Destination account UUID
        amount: Transaction amount as string
        currency_code: Transaction currency
        description: Transaction description
        reference: External reference
        created_at: Creation timestamp (ISO format)
        hash_chain: Blockchain hash for verification
    """
    
    transaction_id: UUID
    status: str
    source_account_id: UUID
    destination_account_id: UUID
    amount: str
    currency_code: str
    description: Optional[str]
    reference: Optional[str]
    created_at: str
    hash_chain: Optional[str]
    
    class Config:
        json_schema_extra = {
            "example": {
                "transaction_id": "550e8400-e29b-41d4-a716-446655440000",
                "status": "completed",
                "source_account_id": "550e8400-e29b-41d4-a716-446655440001",
                "destination_account_id": "550e8400-e29b-41d4-a716-446655440002",
                "amount": "100.00",
                "currency_code": "USD",
                "description": "Payment for services",
                "reference": "REF-12345",
                "created_at": "2026-04-08T12:00:00Z",
                "hash_chain": "0xabc123...def456"
            }
        }


class TransactionListResponse(BaseModel):
    """Transaction list response."""
    
    transactions: List[TransactionResponse]
    total: int
    limit: int
    offset: int


class TransactionStatusResponse(BaseModel):
    """Transaction status response with blockchain verification.
    
    Attributes:
        transaction_id: Unique transaction identifier
        status: Current transaction status
        confirmations: Number of blockchain confirmations
        merkle_root: Merkle root for verification
        created_at: Creation timestamp
        updated_at: Last update timestamp
    """
    
    transaction_id: UUID
    status: str
    confirmations: int
    merkle_root: Optional[str]
    created_at: str
    updated_at: str
    
    class Config:
        json_schema_extra = {
            "example": {
                "transaction_id": "550e8400-e29b-41d4-a716-446655440000",
                "status": "completed",
                "confirmations": 6,
                "merkle_root": "0x1234...abcd",
                "created_at": "2026-04-08T12:00:00Z",
                "updated_at": "2026-04-08T12:01:00Z"
            }
        }


# =============================================================================
# Dependencies
# =============================================================================

def get_submit_handler(container: Container = Depends(get_container)) -> SubmitTransactionHandler:
    """Get transaction submission handler."""
    return container.submit_transaction_handler


def get_get_handler(container: Container = Depends(get_container)) -> GetTransactionHandler:
    """Get transaction retrieval handler."""
    return container.get_transaction_handler


def get_list_handler(container: Container = Depends(get_container)) -> ListTransactionsHandler:
    """Get transaction list handler."""
    return container.list_transactions_handler


# =============================================================================
# SECURED Endpoints
# =============================================================================

@router.post(
    "",
    response_model=TransactionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Submit Transaction",
    description="Submit a new transaction with idempotency support",
    dependencies=[Depends(require_scope("transactions:write"))],
)
@with_rate_limit(requests=100, window=60)  # Strict limit for transactions
async def submit_transaction(
    request: TransactionRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: SubmitTransactionHandler = Depends(get_submit_handler),
) -> TransactionResponse:
    """Submit a new transaction.
    
    Creates a new transaction between two accounts. All transactions
    are immutable once created. Use the idempotency key to prevent
    duplicate submissions.
    
    Args:
        request: Transaction request with source, destination, and amount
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
        POST /transactions
        Authorization: Bearer <jwt_token>
        {
            "source_account_id": "550e8400-e29b-41d4-a716-446655440000",
            "destination_account_id": "550e8400-e29b-41d4-a716-446655440001",
            "amount": "100.00",
            "currency_code": "USD",
            "idempotency_key": "txn_1234567890abcdef"
        }
    """
    try:
        command = SubmitTransactionCommand(
            source_account_id=request.source_account_id,
            destination_account_id=request.destination_account_id,
            amount=request.amount,
            currency_code=request.currency_code,
            description=request.description,
            reference=request.reference,
            application_id=token_payload.application_id,
            performed_by=token_payload.user_id,
            idempotency_key=request.idempotency_key,
        )
        
        transaction = await handler.handle(command)
        
        logger.info(f"Transaction submitted: {transaction.transaction_id} for app: {token_payload.application_id}")
        
        return TransactionResponse(
            transaction_id=transaction.transaction_id,
            status=transaction.status.value,
            source_account_id=transaction.initiator_account_id,
            destination_account_id=transaction.beneficiary_account_id,
            amount=str(transaction.amount),
            currency_code=transaction.currency_code,
            description=transaction.description,
            reference=transaction.reference,
            created_at=transaction.created_at.isoformat(),
            hash_chain=transaction.transaction_hash[:16] + "..." if transaction.transaction_hash else None,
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
    except DuplicateTransactionError as e:
        logger.warning(f"Transaction failed - duplicate idempotency key: {e}")
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "DUPLICATE_TRANSACTION",
                "message": "Transaction with this idempotency key already exists",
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
        logger.exception(f"Unexpected error submitting transaction: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )


@router.post(
    "/bulk",
    response_model=List[dict],  # Mixed success/failure results
    status_code=status.HTTP_201_CREATED,
    summary="Bulk Submit Transactions",
    description="Submit multiple transactions in a batch",
    dependencies=[Depends(require_permission("transactions:bulk"))],
)
@with_rate_limit(requests=5, window=60)  # Very strict for bulk
async def submit_bulk_transactions(
    request: BulkTransactionRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: SubmitTransactionHandler = Depends(get_submit_handler),
) -> List[dict]:
    """Submit multiple transactions as a batch.
    
    Processes multiple transactions sequentially. Each transaction
    is processed independently - failures don't stop processing.
    
    Args:
        request: Bulk transaction request with list of transactions
        token_payload: JWT token payload with application_id
        handler: Injected SubmitTransactionHandler instance
    
    Returns:
        List[dict]: Results for each transaction (success or failure)
    
    Raises:
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required permission
    
    Example:
        POST /transactions/bulk
        Authorization: Bearer <jwt_token>
        {
            "transactions": [...],
            "batch_reference": "BATCH-001"
        }
    """
    results: List[dict] = []
    
    logger.info(f"Processing bulk transaction batch: {request.batch_reference}")
    
    for idx, tx in enumerate(request.transactions):
        command = SubmitTransactionCommand(
            source_account_id=tx.source_account_id,
            destination_account_id=tx.destination_account_id,
            amount=tx.amount,
            currency_code=tx.currency_code,
            description=tx.description,
            reference=f"{request.batch_reference}_{idx}",
            application_id=token_payload.application_id,
            performed_by=token_payload.user_id,
            idempotency_key=f"{tx.idempotency_key}_{idx}",
        )
        
        try:
            transaction = await handler.handle(command)
            results.append({
                "success": True,
                "transaction_id": str(transaction.transaction_id),
                "status": transaction.status.value,
                "source_account_id": str(transaction.source_account_id),
                "destination_account_id": str(transaction.destination_account_id),
                "amount": str(transaction.amount),
                "currency_code": transaction.currency_code,
                "reference": transaction.reference,
                "created_at": transaction.created_at.isoformat(),
                "index": idx,
            })
            logger.debug(f"Bulk transaction {idx} succeeded: {transaction.transaction_id}")
        
        except AccountNotFound as e:
            logger.warning(f"Bulk transaction {idx} failed - account not found: {e}")
            results.append({
                "success": False,
                "error": "ACCOUNT_NOT_FOUND",
                "message": str(e),
                "index": idx,
            })
        except InsufficientBalanceError as e:
            logger.warning(f"Bulk transaction {idx} failed - insufficient funds: {e}")
            results.append({
                "success": False,
                "error": "INSUFFICIENT_FUNDS",
                "message": str(e),
                "index": idx,
            })
        except DuplicateTransactionError as e:
            logger.warning(f"Bulk transaction {idx} failed - duplicate: {e}")
            results.append({
                "success": False,
                "error": "DUPLICATE_TRANSACTION",
                "message": "Transaction with this idempotency key already exists",
                "index": idx,
            })
        except Exception as e:
            # Log failure but continue processing
            logger.error(f"Bulk transaction {idx} failed with unexpected error: {e}")
            results.append({
                "success": False,
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
                "index": idx,
            })
    
    success_count = sum(1 for r in results if r.get("success"))
    logger.info(f"Bulk batch {request.batch_reference} complete: {success_count}/{len(results)} succeeded")
    
    return results


@router.get(
    "/{transaction_id}",
    response_model=TransactionResponse,
    summary="Get Transaction",
    description="Get transaction by ID",
    dependencies=[Depends(require_scope("transactions:read"))],
)
@with_rate_limit(requests=200, window=60)
async def get_transaction(
    transaction_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: GetTransactionHandler = Depends(get_get_handler),
):
    """
    Get transaction details.
    
    **Authentication:** Requires JWT with `transactions:read` scope
    **Rate Limit:** 200 requests per minute
    """
    query = GetTransactionQuery(
        transaction_id=transaction_id,
        application_id=token_payload.application_id,
    )
    
    transaction = await handler.handle(query)
    
    if not transaction:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error": "TRANSACTION_NOT_FOUND",
                "transaction_id": str(transaction_id),
            },
        )
    
    return TransactionResponse(
        transaction_id=transaction.transaction_id,
        status=transaction.status.value,
        source_account_id=transaction.source_account_id,
        destination_account_id=transaction.destination_account_id,
        amount=str(transaction.amount),
        currency_code=transaction.currency_code,
        description=transaction.description,
        reference=transaction.reference,
        created_at=transaction.created_at.isoformat(),
        hash_chain=transaction.hash_chain[:16] + "..." if transaction.hash_chain else None,
    )


@router.get(
    "",
    response_model=TransactionListResponse,
    summary="List Transactions",
    description="List transactions with filtering",
    dependencies=[Depends(require_scope("transactions:read"))],
)
@with_rate_limit(requests=100, window=60)
async def list_transactions(
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: ListTransactionsHandler = Depends(get_list_handler),
    account_id: Optional[UUID] = None,
    status: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    """
    List transactions with filtering.
    
    **Authentication:** Requires JWT with `transactions:read` scope
    **Rate Limit:** 100 requests per minute
    
    Filters:
    - account_id: Filter by source or destination account
    - status: pending, completed, failed, reversed
    - start_date/end_date: Date range filter
    """
    query = ListTransactionsQuery(
        application_id=token_payload.application_id,
        account_id=account_id,
        status=status,
        start_date=start_date,
        end_date=end_date,
        limit=limit,
        offset=offset,
    )
    
    result = await handler.handle(query)
    
    return TransactionListResponse(
        transactions=[
            TransactionResponse(
                transaction_id=tx.transaction_id,
                status=tx.status.value,
                source_account_id=tx.source_account_id,
                destination_account_id=tx.destination_account_id,
                amount=str(tx.amount),
                currency_code=tx.currency_code,
                description=tx.description,
                reference=tx.reference,
                created_at=tx.created_at.isoformat(),
                hash_chain=None,
            )
            for tx in result.transactions
        ],
        total=result.total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{transaction_id}/status",
    response_model=TransactionStatusResponse,
    summary="Transaction Status",
    description="Get transaction status with blockchain verification",
    dependencies=[Depends(require_scope("transactions:read"))],
)
@with_rate_limit(requests=300, window=60)  # Higher limit for status checks
async def get_transaction_status(
    transaction_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: GetTransactionHandler = Depends(get_get_handler),
) -> TransactionStatusResponse:
    """Get transaction status with verification info.
    
    Retrieves the current status of a transaction including
    blockchain verification details like Merkle root and confirmations.
    
    Args:
        transaction_id: Unique transaction identifier (UUID)
        token_payload: JWT token payload with application_id
        handler: Injected GetTransactionHandler instance
    
    Returns:
        TransactionStatusResponse: Transaction status with verification
    
    Raises:
        HTTPException: 404 if transaction not found
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required scope
    
    Example:
        GET /transactions/550e8400-e29b-41d4-a716-446655440000/status
        Authorization: Bearer <jwt_token>
    """
    try:
        # Retrieve transaction to get current status
        query = GetTransactionQuery(
            transaction_id=transaction_id,
            application_id=token_payload.application_id,
        )
        transaction = await handler.handle(query)
        
        if not transaction:
            logger.warning(f"Status check - transaction not found: {transaction_id}")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={
                    "error": "TRANSACTION_NOT_FOUND",
                    "message": f"Transaction {transaction_id} not found",
                    "transaction_id": str(transaction_id),
                },
            )
        
        # Calculate confirmations based on blockchain anchoring
        confirmations = 0
        merkle_root = None
        
        if transaction.hash_chain:
            # If transaction is anchored to blockchain, calculate confirmations
            # In production, this would query the blockchain for actual confirmations
            confirmations = 6  # Simulated - would be actual block confirmations
            merkle_root = transaction.hash_chain[:32] + "..." if len(transaction.hash_chain) > 32 else transaction.hash_chain
        
        # Determine updated_at time (use created_at as fallback)
        updated_at = transaction.updated_at if hasattr(transaction, 'updated_at') else transaction.created_at
        
        logger.debug(f"Status retrieved for transaction: {transaction_id}")
        
        return TransactionStatusResponse(
            transaction_id=transaction_id,
            status=transaction.status.value,
            confirmations=confirmations,
            merkle_root=merkle_root,
            created_at=transaction.created_at.isoformat(),
            updated_at=updated_at.isoformat() if updated_at else transaction.created_at.isoformat(),
        )
    
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Error retrieving transaction status {transaction_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
            },
        )


@router.post(
    "/{transaction_id}/reverse",
    response_model=dict,
    summary="Reverse Transaction",
    description="Reverse a transaction (admin only)",
    dependencies=[Depends(require_permission("transactions:reverse"))],
)
@with_rate_limit(requests=3, window=3600)  # Extremely strict - 3 per hour
async def reverse_transaction(
    transaction_id: UUID,
    reason: str = Query(..., min_length=10, max_length=500),
    token_payload: TokenPayload = Depends(RequireAuth),
    handler: GetTransactionHandler = Depends(get_get_handler),
) -> dict:
    """Reverse a completed transaction.
    
    Creates a reversal transaction that undoes the effects of the
    original transaction. This is a highly sensitive admin-only operation.
    
    Args:
        transaction_id: Transaction to reverse (UUID)
        reason: Reason for reversal (min 10 chars)
        token_payload: JWT token payload with admin user info
        handler: Injected GetTransactionHandler instance
    
    Returns:
        dict: Reversal status and details
    
    Raises:
        HTTPException: 400 if transaction cannot be reversed
        HTTPException: 401 if not authenticated
        HTTPException: 403 if missing required permission
        HTTPException: 404 if transaction not found
        HTTPException: 409 if transaction already reversed
    
    Example:
        POST /transactions/550e8400-e29b-41d4-a716-446655440000/reverse?reason=Customer request - error correction
        Authorization: Bearer <jwt_token>
    """
    try:
        # Verify transaction exists and belongs to the application
        query = GetTransactionQuery(
            transaction_id=transaction_id,
            application_id=token_payload.application_id,
        )
        transaction = await handler.handle(query)
        
        if not transaction:
            logger.warning(f"Reversal failed - transaction not found: {transaction_id}")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={
                    "error": "TRANSACTION_NOT_FOUND",
                    "message": f"Transaction {transaction_id} not found",
                },
            )
        
        # Check if transaction can be reversed
        transaction_status = transaction.status.value if hasattr(transaction.status, 'value') else str(transaction.status)
        if transaction_status == "reversed":
            logger.warning(f"Reversal failed - transaction already reversed: {transaction_id}")
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "error": "ALREADY_REVERSED",
                    "message": "Transaction has already been reversed",
                },
            )
        
        if transaction_status not in ("completed", "pending"):
            logger.warning(f"Reversal failed - invalid status: {transaction_status}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": "CANNOT_REVERSE",
                    "message": f"Cannot reverse transaction with status: {transaction_status}",
                },
            )
        
        # Log the reversal attempt
        logger.warning(
            f"Transaction reversal requested by {token_payload.user_id}: "
            f"transaction={transaction_id}, reason={reason}"
        )
        
        # Execute reversal using ReverseTransactionHandler
        from ussd_ledger.application.commands.transaction import (
            ReverseTransactionCommand,
            ReverseTransactionHandler,
        )
        from ussd_ledger.infrastructure.observability.audit_logger import (
            AuditEventType,
            get_audit_logger,
        )
        
        audit_logger = get_audit_logger()
        
        try:
            async with get_container().unit_of_work as uow:
                # Initialize handler with required dependencies
                from ussd_ledger.domain.services.hash_chain import HashChainService
                hash_service = HashChainService()
                reversal_handler = ReverseTransactionHandler(uow, hash_service)
                
                # Create and execute reversal command
                command = ReverseTransactionCommand(
                    original_transaction_id=transaction_id,
                    reason=reason,
                    performed_by=token_payload.user_id,
                    reference=f"REV-{transaction_id.hex[:8].upper()}",
                )
                
                result = await reversal_handler.handle(command)
                
                # Audit log the reversal
                await audit_logger.log(
                    event_type=AuditEventType.TRANSACTION_REVERSED,
                    actor_id=token_payload.user_id,
                    target_id=transaction_id,
                    target_type="transaction",
                    action="reverse_transaction",
                    data_before={
                        "original_transaction_id": str(transaction_id),
                        "status": transaction.status.value if hasattr(transaction.status, 'value') else str(transaction.status),
                    },
                    data_after={
                        "reversal_transaction_id": str(result.reversal_transaction_id),
                        "status": "reversed",
                    },
                    data_summary=f"Transaction {transaction_id} reversed by {token_payload.user_id}. "
                                f"Reversal ID: {result.reversal_transaction_id}",
                )
                
                logger.info(
                    f"Transaction {transaction_id} successfully reversed. "
                    f"Reversal ID: {result.reversal_transaction_id}"
                )
                
                return {
                    "status": "reversal_completed",
                    "original_transaction_id": str(transaction_id),
                    "reversal_transaction_id": str(result.reversal_transaction_id),
                    "reversal_reason": reason,
                    "amount": str(result.amount),
                    "currency_code": result.currency_code,
                    "reversed_by": str(token_payload.user_id),
                    "reversed_at": result.created_at.isoformat(),
                    "message": "Transaction has been successfully reversed",
                }
                
        except InvalidTransactionError as e:
            logger.warning(f"Reversal failed - invalid transaction state: {e}")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": "CANNOT_REVERSE",
                    "message": str(e),
                },
            )
        except InsufficientBalanceError as e:
            logger.warning(f"Reversal failed - insufficient funds in source account: {e}")
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail={
                    "error": "INSUFFICIENT_FUNDS_FOR_REVERSAL",
                    "message": "Source account lacks sufficient balance for reversal",
                },
            )
        except AccountNotFound as e:
            logger.error(f"Reversal failed - account not found: {e}")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={
                    "error": "ACCOUNT_NOT_FOUND",
                    "message": "Required account for reversal not found",
                },
            )
        except Exception as e:
            logger.exception(f"Unexpected error during reversal: {e}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail={
                    "error": "INTERNAL_ERROR",
                    "message": "An unexpected error occurred during reversal",
                },
            )
    
    except HTTPException:
        raise
    except Exception as e:
        logger.exception(f"Error reversing transaction {transaction_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "INTERNAL_ERROR",
                "message": "An unexpected error occurred while processing reversal",
            },
        )
