"""USSD domain exceptions - aligned with PostgreSQL immutable ledger.

Exceptions map to error conditions that generate session_events
with appropriate severity levels for audit and monitoring.
"""

from typing import Optional

from ussd_ledger.domain.exceptions.base import DomainException


class UssdException(DomainException):
    """Base exception for USSD domain."""
    
    pass


class SessionNotFound(UssdException):
    """Raised when a USSD session cannot be found."""
    
    def __init__(self, session_id: str):
        self.session_id = session_id
        super().__init__(f"USSD session not found: {session_id}")


class SessionExpiredException(UssdException):
    """Raised when attempting to interact with an expired session."""
    
    def __init__(self, session_id: str, reason: Optional[str] = None):
        self.session_id = session_id
        self.reason = reason or "Session has expired due to inactivity"
        super().__init__(f"Session {session_id} expired: {self.reason}")


class InvalidSessionState(UssdException):
    """Raised when an operation is not valid for the current session state."""
    
    def __init__(self, session_id: str, current_state: str, expected_states: list):
        self.session_id = session_id
        self.current_state = current_state
        self.expected_states = expected_states
        super().__init__(
            f"Invalid session state for {session_id}: "
            f"current={current_state}, expected={expected_states}"
        )


class MaxSessionsExceeded(UssdException):
    """Raised when a user has exceeded the maximum allowed active sessions."""
    
    def __init__(self, msisdn: str, max_sessions: int):
        self.msisdn = msisdn
        self.max_sessions = max_sessions
        super().__init__(
            f"Maximum active sessions ({max_sessions}) exceeded for {msisdn}"
        )


class PinVerificationFailed(UssdException):
    """Raised when PIN verification fails."""
    
    def __init__(self, attempts_remaining: int):
        self.attempts_remaining = attempts_remaining
        super().__init__(
            f"PIN verification failed. {attempts_remaining} attempts remaining."
        )


class PinLocked(UssdException):
    """Raised when the PIN has been locked due to too many failed attempts."""
    
    def __init__(self, lock_duration_minutes: int = 30):
        self.lock_duration_minutes = lock_duration_minutes
        super().__init__(
            f"PIN locked due to too many failed attempts. "
            f"Try again in {lock_duration_minutes} minutes."
        )


class InvalidMenuState(UssdException):
    """Raised when attempting to navigate to an invalid menu state."""
    
    def __init__(self, menu_id: str, available_menus: list):
        self.menu_id = menu_id
        self.available_menus = available_menus
        super().__init__(
            f"Invalid menu state: {menu_id}. "
            f"Available: {', '.join(available_menus)}"
        )


class TransactionNotAllowed(UssdException):
    """Raised when a transaction is not allowed in the current session context."""
    
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f"Transaction not allowed: {reason}")


class FraudDetectedException(UssdException):
    """Raised when fraud is detected during session."""
    
    def __init__(self, session_id: str, reason: str, fraud_score: int):
        self.session_id = session_id
        self.reason = reason
        self.fraud_score = fraud_score
        super().__init__(
            f"Fraud detected in session {session_id}: {reason} "
            f"(score: {fraud_score})"
        )


class SimSwapDetectedException(UssdException):
    """Raised when SIM swap is detected during session."""
    
    def __init__(self, session_id: str, device_fingerprint_id: Optional[str] = None):
        self.session_id = session_id
        self.device_fingerprint_id = device_fingerprint_id
        super().__init__(
            f"SIM swap detected in session {session_id}. "
            "Additional verification required."
        )


class DeviceBlacklisted(UssdException):
    """Raised when attempting to use a blacklisted device."""
    
    def __init__(self, device_fingerprint_id: str, reason: Optional[str] = None):
        self.device_fingerprint_id = device_fingerprint_id
        self.reason = reason or "Device is blacklisted"
        super().__init__(f"Device access denied: {self.reason}")


class VelocityLimitExceeded(UssdException):
    """Raised when velocity limits are exceeded."""
    
    def __init__(self, limit_type: str, current: int, maximum: int):
        self.limit_type = limit_type
        self.current = current
        self.maximum = maximum
        super().__init__(
            f"Velocity limit exceeded for {limit_type}: "
            f"{current}/{maximum}"
        )


class ShortcodeNotFound(UssdException):
    """Raised when a USSD shortcode is not configured."""
    
    def __init__(self, shortcode: str, operator_code: Optional[str] = None):
        self.shortcode = shortcode
        self.operator_code = operator_code
        msg = f"Shortcode not found: {shortcode}"
        if operator_code:
            msg += f" for operator {operator_code}"
        super().__init__(msg)


class ShortcodeInactive(UssdException):
    """Raised when a shortcode route is inactive."""
    
    def __init__(self, shortcode: str, reason: Optional[str] = None):
        self.shortcode = shortcode
        self.reason = reason or "Route is currently inactive"
        super().__init__(f"Shortcode {shortcode} is inactive: {self.reason}")


class CircuitBreakerOpen(UssdException):
    """Raised when circuit breaker is open for a route."""
    
    def __init__(self, route_id: str, failure_threshold: float):
        self.route_id = route_id
        self.failure_threshold = failure_threshold
        super().__init__(
            f"Service temporarily unavailable for route {route_id}. "
            f"Circuit breaker open (threshold: {failure_threshold})."
        )


class EncryptionError(UssdException):
    """Raised when encryption/decryption fails."""
    
    def __init__(self, operation: str, reason: str):
        self.operation = operation
        self.reason = reason
        super().__init__(f"Encryption error during {operation}: {reason}")


class SessionAlreadyExists(UssdException):
    """Raised when attempting to create a session that already exists."""
    
    def __init__(self, session_code: str):
        self.session_code = session_code
        super().__init__(f"Session with code {session_code} already exists")


class PinNotSetError(UssdException):
    """Raised when PIN verification is attempted but PIN is not set."""
    
    def __init__(self, account_id: Optional[str] = None):
        self.account_id = account_id
        super().__init__("PIN not set for this account. Please set a PIN first.")
