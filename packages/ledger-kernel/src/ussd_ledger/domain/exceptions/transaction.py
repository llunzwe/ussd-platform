"""
================================================================================
MODULE: exceptions.transaction
PURPOSE: Transaction domain-specific exceptions for the USSD immutable ledger.
         Provides structured error handling for transaction processing,
         hash chain verification, and idempotency conflicts.
SCOPE: ISO 27001 (A.12.4, A.14.1), PCI DSS 4.0 (Req 10, 11.4), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - typing: Type hints for structured error details
    - uuid: Transaction identifier support
    - exceptions.base: Base exception classes

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from typing import Any, Dict, Optional
from uuid import UUID

from .base import ConflictError, DomainError, NotFoundError, ValidationError


class TransactionError(DomainError):
    """Base transaction error."""
    pass


class TransactionNotFound(NotFoundError):
    """Transaction not found."""
    
    def __init__(self, transaction_id: UUID):
        super().__init__("Transaction", str(transaction_id))


class DuplicateTransactionError(ConflictError):
    """Duplicate transaction detected."""
    
    def __init__(
        self,
        idempotency_key: str,
        existing_transaction_id: Optional[UUID] = None,
    ):
        super().__init__(
            f"Transaction with idempotency key '{idempotency_key}' already exists",
            {
                "idempotency_key": idempotency_key,
                "existing_transaction_id": str(existing_transaction_id) if existing_transaction_id else None,
            },
        )
        self.idempotency_key = idempotency_key
        self.existing_transaction_id = existing_transaction_id


class InvalidTransactionError(ValidationError):
    """Invalid transaction data."""
    
    def __init__(
        self,
        message: str,
        field: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, field, details)


class TransactionAlreadyConfirmed(TransactionError):
    """Transaction is already confirmed."""
    
    def __init__(self, transaction_id: UUID, message: Optional[str] = None):
        super().__init__(
            message or f"Transaction {transaction_id} is already confirmed",
            "TRANSACTION_ALREADY_CONFIRMED",
            {"transaction_id": str(transaction_id)},
        )


class TransactionAlreadyFailed(TransactionError):
    """Transaction has already failed."""
    
    def __init__(self, transaction_id: UUID):
        super().__init__(
            f"Transaction {transaction_id} has already failed",
            "TRANSACTION_ALREADY_FAILED",
            {"transaction_id": str(transaction_id)},
        )


class IdempotencyError(TransactionError):
    """Idempotency check failed."""
    
    def __init__(self, message: str, key: Optional[str] = None):
        super().__init__(
            message,
            "IDEMPOTENCY_ERROR",
            {"key": key} if key else {},
        )


class HashVerificationError(TransactionError):
    """Hash verification failed."""
    
    def __init__(
        self,
        transaction_id: UUID,
        expected_hash: str,
        actual_hash: str,
    ):
        super().__init__(
            f"Hash verification failed for transaction {transaction_id}",
            "HASH_VERIFICATION_FAILED",
            {
                "transaction_id": str(transaction_id),
                "expected_hash": expected_hash,
                "actual_hash": actual_hash,
            },
        )


class ChainIntegrityError(TransactionError):
    """Hash chain integrity violation."""
    
    def __init__(
        self,
        transaction_id: UUID,
        previous_hash: Optional[str],
        expected_previous_hash: Optional[str],
    ):
        super().__init__(
            f"Hash chain integrity error for transaction {transaction_id}",
            "CHAIN_INTEGRITY_ERROR",
            {
                "transaction_id": str(transaction_id),
                "previous_hash": previous_hash,
                "expected_previous_hash": expected_previous_hash,
            },
        )


class InvalidTransactionType(ValidationError):
    """Invalid transaction type."""
    
    def __init__(self, transaction_type: str, allowed_types: Optional[list] = None):
        super().__init__(
            f"Invalid transaction type: '{transaction_type}'",
            "transaction_type",
            {"allowed_types": allowed_types} if allowed_types else {},
        )


class TransactionLimitExceeded(TransactionError):
    """Transaction limit exceeded."""
    
    def __init__(
        self,
        limit_type: str,
        limit_value: str,
        attempted_value: str,
    ):
        super().__init__(
            f"Transaction limit exceeded: {limit_type} limit is {limit_value}, "
            f"attempted {attempted_value}",
            "LIMIT_EXCEEDED",
            {
                "limit_type": limit_type,
                "limit_value": limit_value,
                "attempted_value": attempted_value,
            },
        )
