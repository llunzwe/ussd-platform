"""PIN management API endpoints.

Provides secure endpoints for:
- PIN verification
- PIN setup/change
- PIN reset (admin)
- PIN status checking

PCI DSS 4.0 Compliant: Secure PIN handling with brute-force protection.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, validator

from ussd_ledger.domain.services.pin_service import (
    PinError,
    PinLockedError,
    PinNotSetError,
    PinRepository,
    PinService,
    PinValidationError,
)
from ussd_ledger.infrastructure.observability.audit_logger import get_audit_logger
from ussd_ledger.infrastructure.persistence.cache.redis_cache import RedisCache
from ussd_ledger.interfaces.api.dependencies import Container, get_container, get_current_user
from ussd_ledger.interfaces.api.middleware.auth import RequireAuth
from ussd_ledger.interfaces.api.middleware.rate_limit import get_default_limiter

router = APIRouter(tags=["PIN Management"])

# Rate limiter for PIN endpoints (10 requests per minute)
_pin_limiter = get_default_limiter()


async def rate_limit_pin(request: Request):
    """Rate limiting dependency for PIN endpoints (10/min)."""
    allowed, headers = await _pin_limiter.is_allowed(
        request, 
        custom_key=f"pin:{request.client.host if request.client else 'unknown'}"
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
            headers={"Retry-After": "60"},
        )


# ============================================================================
# Request/Response Models
# ============================================================================

class VerifyPinRequest(BaseModel):
    """PIN verification request."""
    
    account_id: UUID = Field(..., description="Account UUID")
    pin: str = Field(..., min_length=4, max_length=12, description="PIN to verify")
    session_id: Optional[UUID] = Field(None, description="USSD session ID for context")
    
    @validator("pin")
    def validate_pin_digits(cls, v):
        if not v.isdigit():
            raise ValueError("PIN must contain only digits")
        return v


class VerifyPinResponse(BaseModel):
    """PIN verification response."""
    
    success: bool
    message: str
    attempts_remaining: int = 3
    locked_until: Optional[datetime] = None


class SetPinRequest(BaseModel):
    """Set/change PIN request."""
    
    account_id: UUID = Field(..., description="Account UUID")
    new_pin: str = Field(..., min_length=4, max_length=12, description="New PIN")
    old_pin: Optional[str] = Field(None, description="Current PIN (required for changes)")
    
    @validator("new_pin")
    def validate_pin(cls, v):
        if not v.isdigit():
            raise ValueError("PIN must contain only digits")
        
        # Check for sequential digits
        if v in "0123456789" or v in "9876543210":
            raise ValueError("PIN cannot be sequential (e.g., 1234)")
        
        # Check for repeated digits
        if len(set(v)) == 1:
            raise ValueError("PIN cannot be all the same digit (e.g., 1111)")
        
        # Check for common weak PINs
        common_pins = {"0000", "1111", "2222", "3333", "4444", "5555", 
                      "6666", "7777", "8888", "9999", "1234", "4321"}
        if v in common_pins:
            raise ValueError("PIN is too common or easily guessed")
        
        return v


class SetPinResponse(BaseModel):
    """Set PIN response."""
    
    success: bool
    message: str
    expires_at: datetime


class PinStatusResponse(BaseModel):
    """PIN status response."""
    
    is_set: bool
    is_locked: bool
    locked_until: Optional[datetime] = None
    attempts_remaining: int
    last_changed: Optional[datetime] = None
    expires_in_days: Optional[int] = None
    must_change: bool


class ResetPinRequest(BaseModel):
    """Admin PIN reset request."""
    
    account_id: UUID = Field(..., description="Account UUID to reset")
    new_pin: str = Field(..., min_length=4, max_length=12, description="New PIN")
    reason: str = Field(..., description="Reason for reset (audit trail)")
    
    @validator("new_pin")
    def validate_pin(cls, v):
        if not v.isdigit():
            raise ValueError("PIN must contain only digits")
        return v


# ============================================================================
# PIN Verification Endpoint
# ============================================================================

@router.post(
    "/verify",
    response_model=VerifyPinResponse,
    summary="Verify PIN",
    description="Verify account PIN with brute-force protection. Rate limited to 10/min.",
    responses={
        200: {"description": "PIN verified successfully"},
        401: {"description": "Invalid PIN"},
        403: {"description": "Account locked"},
        404: {"description": "Account not found or PIN not set"},
    },
)
async def verify_pin(
    http_request: Request,
    request: VerifyPinRequest,
    current_user: dict = Depends(RequireAuth),
    pin_service: PinService = Depends(lambda: PinService()),
    container: Container = Depends(get_container),
) -> VerifyPinResponse:
    # Apply rate limiting
    await rate_limit_pin(http_request)
    """
    Verify account PIN.
    
    Implements brute-force protection:
    - 3 failed attempts = 30-minute lockout
    - All attempts logged for audit
    - Constant-time comparison to prevent timing attacks
    """
    audit_logger = get_audit_logger()
    
    # Get PIN data from repository using injected pool
    pin_repo = PinRepository(container.db_pool)
    
    try:
        pin_data = await pin_repo.get_pin_data(request.account_id)
        
        if not pin_data:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Account not found",
            )
        
        # Verify PIN
        result = pin_service.verify_pin(
            provided_pin=request.pin,
            stored_hash=pin_data.get("pin_hash"),
            salt=pin_data.get("pin_salt"),
            account_id=request.account_id,
            attempts=pin_data.get("attempts", 0),
            locked_until=pin_data.get("locked_until"),
        )
        
        if result.is_locked:
            await pin_repo.record_failed_attempt(
                request.account_id,
                pin_data.get("attempts", 0) + 1,
                result.locked_until,
            )
            await audit_logger.log_security_event(
                event_type="PIN_ACCOUNT_LOCKED",
                user_id=str(current_user.get("user_id")),
                details={
                    "account_id": str(request.account_id),
                    "locked_until": result.locked_until.isoformat(),
                },
                ip_address=http_request.client.host if http_request.client else None,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "message": f"Account locked until {result.locked_until.isoformat()}",
                    "locked_until": result.locked_until.isoformat(),
                },
            )
        
        if not result.is_valid:
            # Record failed attempt
            new_attempts = pin_data.get("attempts", 0) + 1
            locked_until = None
            
            if new_attempts >= pin_service.MAX_ATTEMPTS:
                locked_until = datetime.now(timezone.utc) + timedelta(
                    minutes=pin_service.LOCKOUT_MINUTES
                )
            
            await pin_repo.record_failed_attempt(
                request.account_id,
                new_attempts,
                locked_until,
            )
            
            await audit_logger.log_security_event(
                event_type="PIN_VERIFICATION_FAILED",
                user_id=str(current_user.get("user_id")),
                details={
                    "account_id": str(request.account_id),
                    "attempts": new_attempts,
                    "locked": locked_until is not None,
                },
                ip_address=http_request.client.host if http_request.client else None,
            )
            
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "message": result.error_message,
                    "attempts_remaining": result.attempts_remaining,
                },
            )
        
        # Success: Reset attempts
        await pin_repo.reset_attempts(request.account_id)
        
        # Audit log successful verification
        await audit_logger.log_security_event(
            event_type="PIN_VERIFICATION_SUCCESS",
            user_id=str(current_user.get("user_id")),
            details={
                "account_id": str(request.account_id),
                "session_id": str(request.session_id) if request.session_id else None,
            },
            ip_address=http_request.client.host if http_request.client else None,
        )
        
        return VerifyPinResponse(
            success=True,
            message="PIN verified successfully",
            attempts_remaining=pin_service.MAX_ATTEMPTS,
        )
        
    finally:
        # Pool is managed by container, don't close it
        pass


# ============================================================================
# PIN Setup/Change Endpoint
# ============================================================================

@router.post(
    "/set",
    response_model=SetPinResponse,
    summary="Set or change PIN",
    description="Set initial PIN or change existing PIN. Rate limited to 10/min.",
    responses={
        200: {"description": "PIN set successfully"},
        400: {"description": "Invalid PIN format or in history"},
        401: {"description": "Current PIN incorrect"},
        403: {"description": "Account locked"},
    },
)
async def set_pin(
    http_request: Request,
    request: SetPinRequest,
    current_user: dict = Depends(RequireAuth),
    pin_service: PinService = Depends(lambda: PinService()),
    container: Container = Depends(get_container),
) -> SetPinResponse:
    # Apply rate limiting
    await rate_limit_pin(http_request)
    """
    Set or change account PIN.
    
    Security requirements:
    - 4-12 digits only
    - Cannot be sequential (1234, 4321)
    - Cannot be repeated (1111)
    - Cannot be common weak PIN
    - Cannot reuse recent PINs (history of 5)
    - Requires old PIN for changes
    - Expires after 90 days
    """
    audit_logger = get_audit_logger()
    
    # Use injected pool from container
    pin_repo = PinRepository(container.db_pool)
    
    try:
        # Get current PIN data
        pin_data = await pin_repo.get_pin_data(request.account_id)
        
        if not pin_data:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Account not found",
            )
        
        # Check if account is locked
        if pin_data.get("locked_until") and datetime.now(timezone.utc) < pin_data["locked_until"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Account locked until {pin_data['locked_until'].isoformat()}",
            )
        
        # If PIN already set, verify old PIN
        if pin_data.get("pin_hash") and request.old_pin:
            verify_result = pin_service.verify_pin(
                provided_pin=request.old_pin,
                stored_hash=pin_data["pin_hash"],
                salt=pin_data["pin_salt"],
                account_id=request.account_id,
                attempts=0,  # Don't count change attempts as failures
            )
            
            if not verify_result.is_valid:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Current PIN is incorrect",
                )
        elif pin_data.get("pin_hash") and not request.old_pin:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Current PIN required to change PIN",
            )
        
        # Validate new PIN format
        try:
            pin_service.validate_pin_format(request.new_pin)
        except PinValidationError as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(e),
            )
        
        # Check PIN history
        history = pin_data.get("history", [])
        salt = pin_data.get("pin_salt") or pin_service.generate_salt()
        
        if history and not pin_service.check_pin_history(
            request.new_pin, salt, request.account_id, history
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot reuse a recent PIN",
            )
        
        # Generate new salt if first time
        if not pin_data.get("pin_salt"):
            salt = pin_service.generate_salt()
        
        # Hash new PIN
        new_hash = pin_service.hash_pin(request.new_pin, salt, request.account_id)
        
        # Update history (keep last 5)
        new_history = [new_hash] + history[:4]
        
        # Save to database
        await pin_repo.update_pin(
            request.account_id,
            new_hash,
            salt,
            new_history,
        )
        
        expires_at = datetime.now(timezone.utc) + timedelta(days=90)
        
        # Audit log PIN change
        await audit_logger.log_security_event(
            event_type="PIN_CHANGED",
            user_id=str(current_user.get("user_id")),
            details={"account_id": str(request.account_id)},
            ip_address=http_request.client.host if http_request.client else None,
        )
        
        return SetPinResponse(
            success=True,
            message="PIN set successfully",
            expires_at=expires_at,
        )
        
    finally:
        # Pool is managed by container, don't close it
        pass


# ============================================================================
# PIN Status Endpoint
# ============================================================================

@router.get(
    "/status/{account_id}",
    response_model=PinStatusResponse,
    summary="Get PIN status",
    description="Check PIN status including lockout and expiry.",
)
async def get_pin_status(
    account_id: UUID,
    current_user: dict = Depends(RequireAuth),
    pin_service: PinService = Depends(lambda: PinService()),
    container: Container = Depends(get_container),
) -> PinStatusResponse:
    """Get current PIN status for account."""
    # Use injected pool from container
    pin_repo = PinRepository(container.db_pool)
    
    try:
        pin_data = await pin_repo.get_pin_data(account_id)
        
        if not pin_data:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Account not found",
            )
        
        # Calculate expiry
        expiry_status = pin_service.calculate_expiry(pin_data.get("last_changed"))
        
        # Check if locked
        is_locked = (
            pin_data.get("locked_until") is not None and
            datetime.now(timezone.utc) < pin_data["locked_until"]
        )
        
        # Calculate attempts remaining
        attempts_remaining = max(
            0,
            pin_service.MAX_ATTEMPTS - pin_data.get("attempts", 0)
        )
        
        return PinStatusResponse(
            is_set=pin_data.get("pin_hash") is not None,
            is_locked=is_locked,
            locked_until=pin_data.get("locked_until") if is_locked else None,
            attempts_remaining=attempts_remaining,
            last_changed=pin_data.get("last_changed"),
            expires_in_days=expiry_status.expires_in_days,
            must_change=expiry_status.must_change,
        )
        
    finally:
        # Pool is managed by container, don't close it
        pass


# ============================================================================
# Admin PIN Reset Endpoint
# ============================================================================

@router.post(
    "/admin/reset",
    summary="Admin PIN reset",
    description="Administrative PIN reset with audit logging. Requires admin role. Rate limited to 10/min.",
    responses={
        200: {"description": "PIN reset successfully"},
        403: {"description": "Admin access required"},
    },
)
async def admin_reset_pin(
    http_request: Request,
    request: ResetPinRequest,
    current_user: dict = Depends(RequireAuth),
    pin_service: PinService = Depends(lambda: PinService()),
    container: Container = Depends(get_container),
):
    # Apply rate limiting
    await rate_limit_pin(http_request)
    """
    Reset account PIN (admin only).
    
    This is for emergency/administrative use only and requires:
    - Admin role
    - Reason for reset (audit trail)
    - Forces PIN change on next login
    """
    audit_logger = get_audit_logger()
    
    # Check admin role
    if "admin" not in current_user.get("roles", []):
        await audit_logger.log_security_event(
            event_type="PIN_RESET_UNAUTHORIZED",
            user_id=str(current_user.get("user_id")),
            details={
                "account_id": str(request.account_id),
                "reason": "Admin access required",
            },
            ip_address=http_request.client.host if http_request.client else None,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required",
        )
    
    # Use injected pool from container
    pin_repo = PinRepository(container.db_pool)
    
    try:
        # Validate new PIN
        try:
            pin_service.validate_pin_format(request.new_pin)
        except PinValidationError as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(e),
            )
        
        # Generate new salt and hash
        salt = pin_service.generate_salt()
        new_hash = pin_service.hash_pin(request.new_pin, salt, request.account_id)
        
        # Save with must_change flag
        await pin_repo.update_pin(
            request.account_id,
            new_hash,
            salt,
            [],  # Clear history on admin reset
        )
        
        # Set must_change flag using repository pattern
        await pin_repo.set_must_change_flag(request.account_id, must_change=True)
        
        # Audit log admin action
        await audit_logger.log_security_event(
            event_type="PIN_RESET_ADMIN",
            user_id=str(current_user.get("user_id")),
            details={
                "account_id": str(request.account_id),
                "reason": request.reason,
            },
            ip_address=http_request.client.host if http_request.client else None,
        )
        
        return {
            "success": True,
            "message": "PIN reset successfully. User must change PIN on next login.",
        }
        
    finally:
        # Pool is managed by container, don't close it
        pass
