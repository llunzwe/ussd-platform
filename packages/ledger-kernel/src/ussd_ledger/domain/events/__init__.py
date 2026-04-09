"""Domain events for the USSD Ledger system.

This module provides comprehensive event types for the event-driven
architecture, supporting event sourcing, CQRS, and audit logging.
"""

from .account import (
    AccountActivated,
    AccountClosed,
    AccountCreated,
    AccountEvent,
    AccountFrozen,
    AccountUnfrozen,
    BalanceUpdated,
    KycVerified,
)
from .base import DomainEvent
from .transaction import (
    HashChainVerificationFailed,
    HashChainVerified,
    TransactionConfirmed,
    TransactionCreated,
    TransactionEvent,
    TransactionFailed,
    TransactionReversed,
    TransactionSubmitted,
)
from .ussd import (
    PinLocked,
    PinVerificationFailed,
    SessionCompleted,
    SessionCreated,
    SessionEvent,
    SessionExpired,
    SessionFinalized,
    SessionFraudDetected,
    SessionInputReceived,
    SessionNavigated,
    SessionTerminated,
    SimSwapDetected,
)

__all__ = [
    # Base
    "DomainEvent",
    # Account
    "AccountEvent",
    "AccountCreated",
    "AccountActivated",
    "AccountFrozen",
    "AccountUnfrozen",
    "AccountClosed",
    "KycVerified",
    "BalanceUpdated",
    # Transaction
    "TransactionEvent",
    "TransactionCreated",
    "TransactionSubmitted",
    "TransactionConfirmed",
    "TransactionFailed",
    "TransactionReversed",
    "HashChainVerified",
    "HashChainVerificationFailed",
    # USSD
    "SessionEvent",
    "SessionCreated",
    "SessionInputReceived",
    "SessionFinalized",
    "SessionCompleted",
    "SessionTerminated",
    "SessionExpired",
    "SessionFraudDetected",
    "SessionNavigated",
    "SimSwapDetected",
    "PinVerificationFailed",
    "PinLocked",
]
