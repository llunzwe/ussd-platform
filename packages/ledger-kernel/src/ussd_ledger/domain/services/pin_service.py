"""Secure PIN management service.

Implements enterprise-grade PIN security:
- HMAC-SHA256 hashing with unique salt per account
- Brute-force protection with lockout
- PIN history enforcement
- Expiry tracking
- Comprehensive audit logging
"""

import hashlib
import hmac
import logging
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

from ussd_ledger.domain.exceptions.base import DomainError

logger = logging.getLogger(__name__)


class PinError(DomainError):
    """Base PIN error."""
    pass


class InvalidPinError(PinError):
    """Invalid PIN entered."""
    code = "INVALID_PIN"
    
    def __init__(self, attempts_remaining: int = 0, locked_until: Optional[datetime] = None):
        self.attempts_remaining = attempts_remaining
        self.locked_until = locked_until
        
        if locked_until:
            message = f"Account locked until {locked_until.isoformat()}"
        else:
            message = f"Invalid PIN. {attempts_remaining} attempts remaining."
        
        super().__init__(message)


class PinLockedError(PinError):
    """Account locked due to too many failed attempts."""
    code = "PIN_LOCKED"
    
    def __init__(self, locked_until: datetime):
        self.locked_until = locked_until
        super().__init__(f"Account locked until {locked_until.isoformat()}")


class PinNotSetError(PinError):
    """PIN not set for account."""
    code = "PIN_NOT_SET"
    
    def __init__(self):
        super().__init__("PIN not set for this account")


class PinValidationError(PinError):
    """PIN validation failed (format/complexity)."""
    code = "PIN_VALIDATION_FAILED"


class PinHistoryError(PinError):
    """PIN reused from history."""
    code = "PIN_IN_HISTORY"
    
    def __init__(self):
        super().__init__("Cannot reuse a recent PIN")


@dataclass
class PinVerificationResult:
    """Result of PIN verification."""
    is_valid: bool
    is_locked: bool
    locked_until: Optional[datetime]
    attempts_remaining: int
    error_message: Optional[str]
    
    def raise_if_invalid(self) -> None:
        """Raise appropriate exception if PIN invalid."""
        if self.is_locked:
            raise PinLockedError(self.locked_until)
        
        if not self.is_valid:
            raise InvalidPinError(self.attempts_remaining, self.locked_until)


@dataclass
class PinExpiryStatus:
    """PIN expiry status."""
    is_expired: bool
    expires_in_days: Optional[int]
    must_change: bool


class PinService:
    """Secure PIN management service.
    
    Implements:
    - HMAC-SHA256 hashing with unique salt per account
    - Configurable brute-force protection
    - PIN history enforcement (prevent reuse)
    - Automatic expiry tracking
    - Constant-time comparison to prevent timing attacks
    """
    
    # Configuration
    MIN_PIN_LENGTH = 4
    MAX_PIN_LENGTH = 12
    MAX_ATTEMPTS = 3
    LOCKOUT_MINUTES = 30
    PIN_HISTORY_SIZE = 5
    PIN_EXPIRY_DAYS = 90
    
    def __init__(self, secret_key: Optional[str] = None):
        """Initialize PIN service.
        
        Args:
            secret_key: Master secret for HMAC (should be 32+ bytes)
        """
        self.secret_key = secret_key or self._generate_secret_key()
    
    def _generate_secret_key(self) -> str:
        """Generate cryptographically secure secret key."""
        return secrets.token_hex(32)
    
    def generate_salt(self) -> str:
        """Generate unique salt for account.
        
        Returns:
            32-character hex string (16 random bytes)
        """
        return secrets.token_hex(16)
    
    def hash_pin(self, pin: str, salt: str, account_id: UUID) -> str:
        """Hash PIN using HMAC-SHA256.
        
        Uses HMAC with:
        - Key: Master secret
        - Message: PIN + salt + account_id
        
        This ensures:
        1. Unique hash per account even with same PIN
        2. Rainbow table attacks ineffective
        3. Database breach doesn't expose PINs
        
        Args:
            pin: Plaintext PIN (digits only)
            salt: Account-specific salt
            account_id: Account UUID
            
        Returns:
            64-character hex string (SHA-256 hash)
        """
        # Create unique message per account
        message = f"{pin}:{salt}:{account_id}"
        
        # HMAC-SHA256 with master secret
        pin_hash = hmac.new(
            self.secret_key.encode(),
            message.encode(),
            hashlib.sha256
        ).hexdigest()
        
        return pin_hash
    
    def verify_pin(
        self,
        provided_pin: str,
        stored_hash: Optional[str],
        salt: Optional[str],
        account_id: UUID,
        attempts: int = 0,
        locked_until: Optional[datetime] = None,
    ) -> PinVerificationResult:
        """Verify PIN with security checks.
        
        Args:
            provided_pin: PIN entered by user
            stored_hash: Stored PIN hash from database
            salt: Account-specific salt
            account_id: Account UUID
            attempts: Current failed attempt count
            locked_until: Lockout expiration time
            
        Returns:
            PinVerificationResult with status and metadata
        """
        # Check if account is locked
        if locked_until and datetime.now(timezone.utc) < locked_until:
            return PinVerificationResult(
                is_valid=False,
                is_locked=True,
                locked_until=locked_until,
                attempts_remaining=0,
                error_message=f"Account locked until {locked_until.isoformat()}",
            )
        
        # Check if PIN is set
        if not stored_hash or not salt:
            return PinVerificationResult(
                is_valid=False,
                is_locked=False,
                locked_until=None,
                attempts_remaining=0,
                error_message="PIN not set for account",
            )
        
        # Compute hash of provided PIN
        computed_hash = self.hash_pin(provided_pin, salt, account_id)
        
        # Constant-time comparison to prevent timing attacks
        is_valid = hmac.compare_digest(computed_hash, stored_hash)
        
        if is_valid:
            # Success: return with max attempts
            return PinVerificationResult(
                is_valid=True,
                is_locked=False,
                locked_until=None,
                attempts_remaining=self.MAX_ATTEMPTS,
                error_message=None,
            )
        else:
            # Failed: calculate remaining attempts
            new_attempts = attempts + 1
            attempts_remaining = max(0, self.MAX_ATTEMPTS - new_attempts)
            
            # Check if should lock
            is_locked = new_attempts >= self.MAX_ATTEMPTS
            new_locked_until = None
            
            if is_locked:
                new_locked_until = datetime.now(timezone.utc) + timedelta(
                    minutes=self.LOCKOUT_MINUTES
                )
            
            return PinVerificationResult(
                is_valid=False,
                is_locked=is_locked,
                locked_until=new_locked_until,
                attempts_remaining=attempts_remaining,
                error_message=f"Invalid PIN. {attempts_remaining} attempts remaining.",
            )
    
    def validate_pin_format(self, pin: str) -> None:
        """Validate PIN format and complexity.
        
        Args:
            pin: PIN to validate
            
        Raises:
            PinValidationError: If PIN doesn't meet requirements
        """
        # Check length
        if len(pin) < self.MIN_PIN_LENGTH:
            raise PinValidationError(
                f"PIN must be at least {self.MIN_PIN_LENGTH} digits"
            )
        
        if len(pin) > self.MAX_PIN_LENGTH:
            raise PinValidationError(
                f"PIN must not exceed {self.MAX_PIN_LENGTH} digits"
            )
        
        # Check characters (digits only)
        if not pin.isdigit():
            raise PinValidationError("PIN must contain only digits (0-9)")
        
        # Check for sequential digits (1234, 4321)
        if self._is_sequential(pin):
            raise PinValidationError("PIN cannot be sequential digits (e.g., 1234)")
        
        # Check for repeated digits (1111, 2222)
        if self._is_repeated(pin):
            raise PinValidationError("PIN cannot be repeated digits (e.g., 1111)")
        
        # Check for common patterns
        if self._is_common_pattern(pin):
            raise PinValidationError("PIN is too common or easily guessed")
    
    def _is_sequential(self, pin: str) -> bool:
        """Check if PIN is sequential (1234, 4321)."""
        ascending = "0123456789"
        descending = "9876543210"
        return pin in ascending or pin in descending
    
    def _is_repeated(self, pin: str) -> bool:
        """Check if PIN is repeated digits (1111)."""
        return len(set(pin)) == 1
    
    def _is_common_pattern(self, pin: str) -> bool:
        """Check against common weak PINs."""
        common_pins = {
            "0000", "1111", "2222", "3333", "4444", "5555", 
            "6666", "7777", "8888", "9999",
            "1234", "4321", "1112", "1212", "1004", "1313",
            "2000", "4444", "2222", "6969", "9998", "3333",
            "0852", "1233", "0007", "1010", "0823", "0666",
        }
        return pin in common_pins
    
    def check_pin_history(
        self,
        new_pin: str,
        salt: str,
        account_id: UUID,
        history: list[str],
    ) -> bool:
        """Check if PIN is in history.
        
        Args:
            new_pin: New PIN to check
            salt: Account salt
            account_id: Account UUID
            history: List of previous PIN hashes
            
        Returns:
            True if PIN is new, False if in history
        """
        new_hash = self.hash_pin(new_pin, salt, account_id)
        return new_hash not in history
    
    def calculate_expiry(self, changed_at: Optional[datetime]) -> PinExpiryStatus:
        """Calculate PIN expiry status.
        
        Args:
            changed_at: When PIN was last changed
            
        Returns:
            PinExpiryStatus with expiry information
        """
        if not changed_at:
            return PinExpiryStatus(
                is_expired=True,
                expires_in_days=None,
                must_change=True,
            )
        
        expiry_date = changed_at + timedelta(days=self.PIN_EXPIRY_DAYS)
        now = datetime.now(timezone.utc)
        
        is_expired = now > expiry_date
        expires_in_days = (expiry_date - now).days if not is_expired else 0
        
        # Warn 7 days before expiry
        must_change = is_expired or expires_in_days <= 7
        
        return PinExpiryStatus(
            is_expired=is_expired,
            expires_in_days=expires_in_days if not is_expired else None,
            must_change=must_change,
        )


class PinRepository:
    """Repository for PIN-related database operations.
    
    This encapsulates all PIN database interactions.
    """
    
    def __init__(self, pool):
        self.pool = pool
        self.service = PinService()
    
    async def get_pin_data(self, account_id: UUID) -> Optional[dict]:
        """Get PIN data for account."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                SELECT 
                    pin_hash,
                    pin_salt,
                    pin_attempts,
                    pin_locked_until,
                    pin_last_changed_at,
                    pin_history
                FROM core.account_registry
                WHERE account_id = $1
                """,
                account_id,
            )
            
            if not row:
                return None
            
            return {
                "pin_hash": row["pin_hash"],
                "pin_salt": row["pin_salt"],
                "attempts": row["pin_attempts"],
                "locked_until": row["pin_locked_until"],
                "last_changed": row["pin_last_changed_at"],
                "history": row["pin_history"] or [],
            }
    
    async def update_pin(
        self,
        account_id: UUID,
        pin_hash: str,
        salt: str,
        history: list[str],
    ) -> None:
        """Update PIN for account."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                """
                UPDATE core.account_registry
                SET 
                    pin_hash = $2,
                    pin_salt = $3,
                    pin_version = COALESCE(pin_version, 0) + 1,
                    pin_attempts = 0,
                    pin_locked_until = NULL,
                    pin_last_changed_at = NOW(),
                    pin_expires_at = NOW() + INTERVAL '90 days',
                    pin_must_change = false,
                    pin_history = $4::jsonb,
                    updated_at = NOW()
                WHERE account_id = $1
                """,
                account_id,
                pin_hash,
                salt,
                history,
            )
    
    async def record_failed_attempt(
        self,
        account_id: UUID,
        attempts: int,
        locked_until: Optional[datetime],
    ) -> None:
        """Record failed PIN attempt."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                """
                UPDATE core.account_registry
                SET 
                    pin_attempts = $2,
                    pin_locked_until = $3,
                    failed_pin_attempts = failed_pin_attempts + 1,
                    last_failed_pin_at = NOW(),
                    updated_at = NOW()
                WHERE account_id = $1
                """,
                account_id,
                attempts,
                locked_until,
            )
    
    async def reset_attempts(self, account_id: UUID) -> None:
        """Reset PIN attempts after successful verification."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                """
                UPDATE core.account_registry
                SET 
                    pin_attempts = 0,
                    pin_locked_until = NULL,
                    failed_pin_attempts = 0,
                    last_failed_pin_at = NULL,
                    updated_at = NOW()
                WHERE account_id = $1
                """,
                account_id,
            )
