"""
================================================================================
MODULE: exceptions.account
PURPOSE: Account domain-specific exceptions for the USSD ledger. Provides
         structured error handling for account operations including status
         transitions, balance checks, and KYC validation.
SCOPE: ISO 27001 (A.9.4, A.12.4), PCI DSS 4.0 (Req 7, 8, 10), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - typing: Type hints for structured error details
    - uuid: Account identifier support
    - exceptions.base: Base exception classes

SECURITY CLASSIFICATION: Internal
================================================================================
"""

from typing import Any, Dict, Optional
from uuid import UUID

from .base import ConflictError, DomainError, NotFoundError, ValidationError


class AccountError(DomainError):
    """Base account error."""
    pass


class AccountNotFound(NotFoundError):
    """Account not found."""
    
    def __init__(self, account_id: UUID):
        super().__init__("Account", str(account_id))


class DuplicateAccountError(ConflictError):
    """Account already exists."""
    
    def __init__(
        self,
        field: str,
        value: str,
        existing_account_id: Optional[UUID] = None,
    ):
        super().__init__(
            f"Account with {field} '{value}' already exists",
            {
                "field": field,
                "value": value,
                "existing_account_id": str(existing_account_id) if existing_account_id else None,
            },
        )
        self.field = field
        self.value = value
        self.existing_account_id = existing_account_id


class InvalidStatusTransition(AccountError):
    """Invalid account status transition."""
    
    def __init__(
        self,
        current_status: str,
        new_status: str,
    ):
        super().__init__(
            f"Cannot transition account from '{current_status}' to '{new_status}'",
            "INVALID_STATUS_TRANSITION",
            {
                "current_status": current_status,
                "new_status": new_status,
            },
        )
        self.current_status = current_status
        self.new_status = new_status


class AccountNotEmpty(AccountError):
    """Account has non-zero balance."""
    
    def __init__(self, balance: str):
        super().__init__(
            f"Cannot close account with non-zero balance: {balance}",
            "ACCOUNT_NOT_EMPTY",
            {"balance": balance},
        )


class InsufficientBalanceError(AccountError):
    """Insufficient balance for transaction."""
    
    def __init__(
        self,
        available: str,
        required: str,
        currency: str = "USD",
    ):
        super().__init__(
            f"Insufficient balance: available {available} {currency}, "
            f"required {required} {currency}",
            "INSUFFICIENT_BALANCE",
            {
                "available": available,
                "required": required,
                "currency": currency,
            },
        )
        self.available = available
        self.required = required
        self.currency = currency


class InvalidKycData(ValidationError):
    """Invalid KYC data."""
    
    def __init__(self, field: str, reason: str):
        super().__init__(
            f"Invalid KYC data for field '{field}': {reason}",
            field,
            {"reason": reason},
        )


class AccountFrozenError(AccountError):
    """Account is frozen."""
    
    def __init__(self, account_id: UUID, reason: Optional[str] = None):
        super().__init__(
            f"Account {account_id} is frozen" + (f": {reason}" if reason else ""),
            "ACCOUNT_FROZEN",
            {
                "account_id": str(account_id),
                "reason": reason,
            },
        )


class AccountClosedError(AccountError):
    """Account is closed."""
    
    def __init__(self, account_id: UUID):
        super().__init__(
            f"Account {account_id} is closed",
            "ACCOUNT_CLOSED",
            {"account_id": str(account_id)},
        )
