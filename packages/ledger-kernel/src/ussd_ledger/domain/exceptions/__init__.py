"""Domain exceptions."""

from .account import (
    AccountError,
    AccountNotEmpty,
    AccountNotFound,
    DuplicateAccountError,
    InsufficientBalanceError,
    InvalidStatusTransition,
)
from .base import DomainError, ValidationError
from .transaction import (
    DuplicateTransactionError,
    IdempotencyError,
    InvalidTransactionError,
    TransactionAlreadyConfirmed,
    TransactionError,
    TransactionNotFound,
)
from .ussd import (
    CircuitBreakerOpen,
    DeviceBlacklisted,
    EncryptionError,
    FraudDetectedException,
    InvalidMenuState,
    InvalidSessionState,
    MaxSessionsExceeded,
    PinLocked,
    PinVerificationFailed,
    SessionAlreadyExists,
    SessionExpiredException,
    SessionNotFound,
    ShortcodeInactive,
    ShortcodeNotFound,
    SimSwapDetectedException,
    TransactionNotAllowed,
    UssdException,
    VelocityLimitExceeded,
)

__all__ = [
    # Base
    "DomainError",
    "ValidationError",
    # Account
    "AccountError",
    "AccountNotFound",
    "DuplicateAccountError",
    "InvalidStatusTransition",
    "AccountNotEmpty",
    "InsufficientBalanceError",
    # Transaction
    "TransactionError",
    "TransactionNotFound",
    "DuplicateTransactionError",
    "InvalidTransactionError",
    "TransactionAlreadyConfirmed",
    "IdempotencyError",
    # USSD
    "UssdException",
    "SessionNotFound",
    "SessionExpiredException",
    "InvalidSessionState",
    "MaxSessionsExceeded",
    "PinVerificationFailed",
    "PinLocked",
    "InvalidMenuState",
    "TransactionNotAllowed",
    "FraudDetectedException",
    "SimSwapDetectedException",
    "DeviceBlacklisted",
    "VelocityLimitExceeded",
    "ShortcodeNotFound",
    "ShortcodeInactive",
    "CircuitBreakerOpen",
    "EncryptionError",
    "SessionAlreadyExists",
]
