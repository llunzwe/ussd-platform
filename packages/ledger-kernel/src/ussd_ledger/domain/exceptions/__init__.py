"""Domain exceptions for the USSD platform.

All custom exceptions inherit from DomainException for consistent
error handling across the application.
"""

from ussd_ledger.domain.exceptions.base import (
    DomainException,
    DomainError,
    ValidationError,
    NotFoundError,
    ConflictError,
    UnauthorizedError,
    ForbiddenError,
)
from ussd_ledger.domain.exceptions.ussd import (
    UssdException,
    SessionNotFound,
    InvalidSessionState,
    SessionExpiredException,
    InvalidMenuState,
    PinVerificationFailed,
    PinLocked,
)

__all__ = [
    # Base
    "DomainException",
    "DomainError",
    "ValidationError",
    "NotFoundError",
    "ConflictError",
    "UnauthorizedError",
    "ForbiddenError",
    # USSD
    "UssdException",
    "SessionNotFound",
    "InvalidSessionState",
    "SessionExpiredException",
    "InvalidMenuState",
    "PinVerificationFailed",
    "PinLocked",
]
