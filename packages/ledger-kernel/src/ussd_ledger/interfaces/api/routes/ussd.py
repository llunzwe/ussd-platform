"""
================================================================================
MODULE: ussd_secured
PURPOSE: SECURED USSD API routes - with JWT authentication and rate limiting
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - fastapi
    - pydantic
    - ussd_ledger.application.commands.ussd
    - ussd_ledger.interfaces.api.middleware.auth
    - ussd_ledger.interfaces.api.middleware.security_bundle

SECURITY CLASSIFICATION: Internal/Confidential

This is the SECURED version of USSD routes that should replace the original.
All endpoints now require:
- JWT authentication (ISO 27001 A.9.4.2)
- Rate limiting (ISO 27001 A.12.1.3)
- Proper audit logging (ISO 27001 A.12.4.1)
- PII masking for MSISDN (GDPR Article 32)

CRITICAL: Replace imports in main.py to use this module instead of ussd.py
================================================================================
"""

from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field

from ussd_ledger.application.commands.ussd import (
    CreateSessionCommand,
    CreateSessionHandler,
    FlagSuspiciousSessionCommand,
    FlagSuspiciousSessionHandler,
    NavigateSessionCommand,
    NavigateSessionHandler,
    ProcessUssdInputCommand,
    ProcessUssdInputHandler,
    TerminateSessionCommand,
    TerminateSessionHandler,
    VerifyPinCommand,
    VerifyPinHandler,
)
from ussd_ledger.domain.exceptions.ussd import (
    DeviceBlacklisted,
    FraudDetectedException,
    MaxSessionsExceeded,
    PinLocked,
    PinVerificationFailed,
    SessionExpiredException,
    SessionNotFound,
    SimSwapDetectedException,
    VelocityLimitExceeded,
)
from ussd_ledger.domain.ports.unit_of_work import UnitOfWork
from ussd_ledger.domain.services.encryption import EncryptionService
from ussd_ledger.domain.ussd.enums import SessionTerminationReason
from ussd_ledger.domain.ussd.session import SessionResponse, SessionStatus
from ussd_ledger.infrastructure.security.auth import TokenPayload
from ussd_ledger.interfaces.api.dependencies import get_encryption_service, get_unit_of_work
from ussd_ledger.interfaces.api.middleware.auth import RequireAuth, require_scope
from ussd_ledger.interfaces.api.middleware.security_bundle import with_rate_limit

router = APIRouter(tags=["USSD Sessions"])


# =============================================================================
# Request/Response Models (Enterprise-grade with enhanced validation)
# =============================================================================

class CreateSessionRequest(BaseModel):
    """Create session request with security fields.
    
    Example:
        {
            "msisdn": "+254712345678",
            "shortcode": "*123#",
            "operator_code": "SAF",
            "network_operator": "Safaricom",
            "device_type": "feature_phone",
            "language_code": "en",
            "country_code": "KE",
            "imsi": "hashed_imsi_value",
            "imei": "hashed_imei_value"
        }
    """
    
    msisdn: str = Field(
        ..., 
        description="Phone number in E.164 format (+XXXXXXXXXXX)",
        examples=["+254712345678", "+233241234567"]
    )
    shortcode: str = Field(
        ..., 
        description="USSD shortcode (e.g., *123#)",
        examples=["*123#", "*713*1234"]
    )
    operator_code: Optional[str] = Field(
        None, 
        description="Mobile network operator code",
        examples=["SAF", "MTN", "VDF"]
    )
    network_operator: Optional[str] = Field(
        None, 
        description="Network operator name",
        examples=["Safaricom", "MTN Ghana"]
    )
    device_type: str = Field(
        "feature_phone", 
        description="Device type",
        examples=["feature_phone", "smartphone"]
    )
    language_code: str = Field(
        "en", 
        description="ISO 639-1 language code",
        examples=["en", "sw", "fr"]
    )
    country_code: Optional[str] = Field(
        None, 
        description="ISO 3166-1 alpha-2 country code",
        examples=["KE", "GH", "NG"]
    )
    
    # Device identifiers (hashed, not stored)
    imsi: Optional[str] = Field(None, description="IMSI (hashed)")
    imei: Optional[str] = Field(None, description="IMEI (hashed)")
    sim_serial: Optional[str] = Field(None, description="SIM serial (hashed)")
    
    # Timeout configuration
    network_timeout_minutes: int = Field(2, ge=1, le=10)
    application_timeout_minutes: int = Field(5, ge=1, le=30)
    absolute_timeout_minutes: int = Field(15, ge=1, le=60)


class SessionResponseDTO(BaseModel):
    """Session response (PII masked).
    
    All PII is masked according to GDPR requirements.
    """
    
    session_id: str = Field(..., description="Unique session identifier (UUID)")
    session_code: str = Field(..., description="Human-readable session code")
    msisdn: Optional[str] = Field(
        None, 
        description="Masked phone number (e.g., +2547****5678)"
    )
    status: str = Field(..., description="Session status")
    menu_state: str = Field(..., description="Current menu state")
    is_finalized: bool = Field(..., description="Whether session is finalized")
    is_completed: bool = Field(..., description="Whether session is completed")
    language_code: str = Field(..., description="ISO language code")
    started_at: str = Field(..., description="Session start timestamp (ISO 8601)")
    expires_at: str = Field(..., description="Session expiration timestamp (ISO 8601)")
    last_activity_at: str = Field(..., description="Last activity timestamp (ISO 8601)")
    fraud_score: int = Field(..., description="Fraud risk score (0-100)")
    is_suspicious: bool = Field(..., description="Whether session is flagged as suspicious")
    device_type: str = Field(..., description="Device type")
    network_operator: Optional[str] = Field(None, description="Network operator")
    country_code: Optional[str] = Field(None, description="Country code")
    session_hash: Optional[str] = Field(None, description="Session hash (truncated)")
    
    class Config:
        from_attributes = True


class ProcessInputRequest(BaseModel):
    """Process USSD input request."""
    
    user_input: str = Field(
        ..., 
        min_length=1, 
        max_length=100,
        description="User input (menu selection, PIN, amount, etc.)"
    )


class ProcessInputResponse(BaseModel):
    """Process input response."""
    
    session_id: str = Field(..., description="Session identifier")
    text: str = Field(..., description="USSD text to display")
    status: str = Field(..., description="Session status")
    current_state: str = Field(..., description="Current menu state")
    input_type: str = Field(..., description="Type of input expected")
    terminate_session: bool = Field(..., description="Whether to terminate session")


class NavigateRequest(BaseModel):
    """Navigate menu request."""
    
    to_menu: str = Field(..., description="Target menu state")
    navigation_action: str = Field(
        "NEXT", 
        pattern="^(NEXT|BACK|HOME|END)$",
        description="Navigation action: NEXT, BACK, HOME, END"
    )
    user_input: Optional[str] = Field(None, description="Optional user input")


class VerifyPinRequest(BaseModel):
    """PIN verification request.
    
    Security: PIN is validated to be 4-8 digits.
    """
    
    pin: str = Field(
        ..., 
        min_length=4, 
        max_length=8, 
        pattern=r"^\d{4,8}$",
        description="PIN (4-8 digits only)"
    )
    account_id: UUID = Field(..., description="Account identifier")
    
    # Additional security fields
    device_fingerprint: Optional[str] = Field(None, description="Device fingerprint")


class VerifyPinResponse(BaseModel):
    """PIN verification response."""
    
    verified: bool = Field(..., description="Whether PIN was verified")
    session_id: str = Field(..., description="Session identifier")
    attempts_remaining: Optional[int] = Field(None, description="Remaining attempts")
    locked: bool = Field(False, description="Whether PIN is locked")


class TerminateRequest(BaseModel):
    """Terminate session request."""
    
    reason: str = Field(
        ..., 
        pattern="^(user_ended|auto_timeout|error_occurred|fraud_detected|sim_swap_detected|admin_terminated|max_pin_attempts)$",
        description="Termination reason"
    )
    terminated_by: Optional[str] = Field(None, description="Who/what terminated the session")


class FlagSuspiciousRequest(BaseModel):
    """Flag session as suspicious request."""
    
    reason: str = Field(..., description="Reason for flagging")
    fraud_score: int = Field(50, ge=0, le=100, description="Fraud score (0-100)")


class SessionHistoryDTO(BaseModel):
    """Session history entry DTO (audit trail)."""
    
    history_id: str = Field(..., description="History entry ID")
    interaction_type: str = Field(..., description="Type of interaction")
    menu_id: Optional[str] = Field(None, description="Menu identifier")
    user_input: Optional[str] = Field(None, description="User input (masked if PIN)")
    system_response: Optional[str] = Field(None, description="System response")
    from_menu: Optional[str] = Field(None, description="Source menu")
    to_menu: Optional[str] = Field(None, description="Target menu")
    navigation_action: Optional[str] = Field(None, description="Navigation action")
    processing_time_ms: Optional[int] = Field(None, description="Processing time in ms")
    created_at: str = Field(..., description="Timestamp (ISO 8601)")


class SessionEventDTO(BaseModel):
    """Session security event DTO (SIEM integration)."""
    
    event_id: str = Field(..., description="Event identifier")
    event_type: str = Field(..., description="Event type")
    event_severity: str = Field(..., description="Event severity")
    event_description: Optional[str] = Field(None, description="Event description")
    event_hash: str = Field(..., description="Event hash for integrity")
    event_data: dict = Field(..., description="Additional event data")
    created_at: str = Field(..., description="Timestamp (ISO 8601)")


# =============================================================================
# Dependency Injection
# =============================================================================

def get_create_session_handler(
    uow: UnitOfWork = Depends(get_unit_of_work),
    encryption: EncryptionService = Depends(get_encryption_service),
) -> CreateSessionHandler:
    """Get create session handler with dependencies."""
    return CreateSessionHandler(uow, encryption)


def get_process_input_handler(
    uow: UnitOfWork = Depends(get_unit_of_work),
) -> ProcessUssdInputHandler:
    """Get process input handler."""
    return ProcessUssdInputHandler(uow)


def get_navigate_handler(
    uow: UnitOfWork = Depends(get_unit_of_work),
) -> NavigateSessionHandler:
    """Get navigate handler."""
    return NavigateSessionHandler(uow)


def get_verify_pin_handler(
    uow: UnitOfWork = Depends(get_unit_of_work),
) -> VerifyPinHandler:
    """Get verify PIN handler."""
    return VerifyPinHandler(uow)


def get_terminate_handler(
    uow: UnitOfWork = Depends(get_unit_of_work),
) -> TerminateSessionHandler:
    """Get terminate handler."""
    return TerminateSessionHandler(uow)


def get_flag_suspicious_handler(
    uow: UnitOfWork = Depends(get_unit_of_work),
) -> FlagSuspiciousSessionHandler:
    """Get flag suspicious handler."""
    return FlagSuspiciousSessionHandler(uow)


# =============================================================================
# SECURED API Endpoints with JWT Auth and Rate Limiting
# =============================================================================

@router.post(
    "",
    response_model=SessionResponseDTO,
    status_code=status.HTTP_201_CREATED,
    summary="Create USSD Session",
    description="Create a new USSD session with encryption and device fingerprinting",
    dependencies=[
        Depends(require_scope("ussd:sessions:create")),
    ],
)
@with_rate_limit(requests=30, window=60)  # Stricter rate limit for session creation
async def create_session(
    request: CreateSessionRequest,
    token: TokenPayload = Depends(RequireAuth),
    x_source_ip: Optional[str] = Header(None, description="Client IP address"),
    handler: CreateSessionHandler = Depends(get_create_session_handler),
):
    """
    Create a new USSD session with enterprise security.
    
    **Authentication:** Requires JWT with `ussd:sessions:create` scope
    **Rate Limit:** 30 requests per minute
    **Audit:** All session creations are logged
    
    **Security Features:**
    - Encrypts MSISDN at rest (AES-256-GCM)
    - Creates device fingerprint for fraud detection
    - Checks velocity limits per device/MSISDN
    - Establishes hash chain for audit integrity
    - Applies fraud detection rules
    
    **Compliance:**
    - ISO 27001: Access control and audit logging
    - PCI DSS: Secure transmission (TLS 1.3)
    - GDPR: PII encryption and masking
    
    **Example JWT Claims:**
    ```json
    {
        "sub": "user_uuid",
        "app_id": "application_uuid",
        "scope": "ussd:sessions:create"
    }
    ```
    """
    # Use application_id from JWT instead of header
    application_id = token.application_id
    
    try:
        command = CreateSessionCommand(
            msisdn=request.msisdn,
            shortcode=request.shortcode,
            application_id=application_id,
            operator_code=request.operator_code,
            network_operator=request.network_operator,
            device_type=request.device_type,
            language_code=request.language_code,
            country_code=request.country_code,
            source_ip=x_source_ip,
            imsi=request.imsi,
            imei=request.imei,
            sim_serial=request.sim_serial,
            network_timeout_minutes=request.network_timeout_minutes,
            application_timeout_minutes=request.application_timeout_minutes,
            absolute_timeout_minutes=request.absolute_timeout_minutes,
        )
        
        session = await handler.handle(command)
        
        return SessionResponseDTO(
            session_id=str(session.session_id),
            session_code=session.session_code,
            msisdn=session._mask_msisdn(session.msisdn) if session.msisdn else None,
            status=session.status.value,
            menu_state=session.context.menu_state,
            is_finalized=session.is_finalized,
            is_completed=session.is_completed,
            language_code=session.context.language_code,
            started_at=session.started_at.isoformat(),
            expires_at=session.get_effective_timeout().isoformat(),
            last_activity_at=session.last_activity_at.isoformat(),
            fraud_score=session.fraud_score,
            is_suspicious=session.is_suspicious,
            device_type=session.context.device_type,
            network_operator=session.context.network_operator,
            country_code=session.context.country_code,
            session_hash=session.session_hash[:16] + "..." if session.session_hash else None,
        )
        
    except MaxSessionsExceeded as e:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": "MAX_SESSIONS_EXCEEDED",
                "message": str(e),
                "max_sessions": e.max_sessions,
            },
        )
    except DeviceBlacklisted as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "DEVICE_BLACKLISTED",
                "message": str(e),
            },
        )
    except SimSwapDetectedException as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "SIM_SWAP_DETECTED",
                "message": str(e),
                "requires_verification": True,
            },
        )
    except VelocityLimitExceeded as e:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": "VELOCITY_LIMIT_EXCEEDED",
                "message": str(e),
                "limit_type": e.limit_type,
            },
        )


@router.post(
    "/{session_id}/input",
    response_model=ProcessInputResponse,
    summary="Process USSD Input",
    description="Process user input with fraud detection and audit logging",
    dependencies=[
        Depends(require_scope("ussd:sessions:write")),
    ],
)
@with_rate_limit(requests=120, window=60)  # Higher limit for input processing
async def process_input(
    session_id: UUID,
    request: ProcessInputRequest,
    token: TokenPayload = Depends(RequireAuth),
    handler: ProcessUssdInputHandler = Depends(get_process_input_handler),
):
    """
    Process USSD user input.
    
    **Authentication:** Requires JWT with `ussd:sessions:write` scope
    **Rate Limit:** 120 requests per minute
    **Audit:** All inputs are logged (PINs masked)
    
    **Processing Steps:**
    1. Validates session is active
    2. Checks fraud score
    3. Records history (PII masked)
    4. Updates session timeout
    5. Processes business logic
    
    **Input Types:**
    - Menu selection: "1", "2", "3"
    - PIN entry: "1234" (automatically masked)
    - Amount: "500.00"
    - Phone number: "+254712345678"
    
    **Security:**
    - PIN inputs are never logged in plain text
    - Fraud detection is applied to each input
    - Session timeout is refreshed
    """
    try:
        command = ProcessUssdInputCommand(
            session_id=session_id,
            user_input=request.user_input,
            application_id=token.application_id,
        )
        
        response = await handler.handle(command)
        
        return ProcessInputResponse(
            session_id=str(session_id),
            text=response.text,
            status=response.session_status.value,
            current_state=response.current_state,
            input_type=response.input_type,
            terminate_session=response.terminate_session,
        )
        
    except SessionNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "SESSION_NOT_FOUND", "session_id": str(session_id)},
        )
    except SessionExpiredException as e:
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail={"error": "SESSION_EXPIRED", "message": str(e)},
        )
    except FraudDetectedException as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "FRAUD_DETECTED",
                "message": str(e),
                "fraud_score": e.fraud_score,
            },
        )


@router.post(
    "/{session_id}/navigate",
    response_model=ProcessInputResponse,
    summary="Navigate Menu",
    description="Navigate between menu states",
    dependencies=[
        Depends(require_scope("ussd:sessions:write")),
    ],
)
@with_rate_limit(requests=100, window=60)
async def navigate(
    session_id: UUID,
    request: NavigateRequest,
    token: TokenPayload = Depends(RequireAuth),
    handler: NavigateSessionHandler = Depends(get_navigate_handler),
):
    """
    Navigate to a different menu state.
    
    **Authentication:** Requires JWT with `ussd:sessions:write` scope
    **Rate Limit:** 100 requests per minute
    
    **Navigation Actions:**
    - NEXT: Navigate to next menu
    - BACK: Return to previous menu
    - HOME: Return to main menu
    - END: End session
    
    **Use Cases:**
    - Timeout recovery
    - Error handling
    - Direct menu access
    - Session reset
    """
    try:
        command = NavigateSessionCommand(
            session_id=session_id,
            to_menu=request.to_menu,
            navigation_action=request.navigation_action,
            user_input=request.user_input,
            application_id=token.application_id,
        )
        
        response = await handler.handle(command)
        
        return ProcessInputResponse(
            session_id=str(session_id),
            text=response.text,
            status=response.session_status.value,
            current_state=response.current_state,
            input_type="text",
            terminate_session=False,
        )
        
    except SessionNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "SESSION_NOT_FOUND"},
        )
    except SessionExpiredException:
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail={"error": "SESSION_EXPIRED"},
        )


@router.post(
    "/{session_id}/verify-pin",
    response_model=VerifyPinResponse,
    summary="Verify PIN",
    description="Verify PIN with attempt tracking and brute force protection",
    dependencies=[
        Depends(require_scope("ussd:pin:verify")),
    ],
)
@with_rate_limit(requests=3, window=60)  # STRICT: Only 3 attempts per minute
async def verify_pin(
    session_id: UUID,
    request: VerifyPinRequest,
    token: TokenPayload = Depends(RequireAuth),
    handler: VerifyPinHandler = Depends(get_verify_pin_handler),
):
    """
    Verify PIN with security checks.
    
    **Authentication:** Requires JWT with `ussd:pin:verify` scope
    **Rate Limit:** 3 attempts per minute (strict to prevent brute force)
    **Audit:** All attempts are logged as security events
    
    **Security Features:**
    - Tracks failed attempts per session
    - Locks after 3 consecutive failures
    - Logs security events for SIEM
    - Rate limited to prevent brute force
    
    **Lockout Policy:**
    - 3 failed attempts = 30-minute lock
    - Security event generated
    - Requires admin unlock or wait period
    
    **PCI DSS Compliance:**
    - PIN never stored in plain text
    - Secure comparison (constant time)
    - Audit trail for all attempts
    """
    try:
        command = VerifyPinCommand(
            session_id=session_id,
            pin=request.pin,
            account_id=request.account_id,
            application_id=token.application_id,
        )
        
        result = await handler.handle(command)
        
        return VerifyPinResponse(
            verified=result,
            session_id=str(session_id),
            attempts_remaining=None,
            locked=False,
        )
        
    except SessionNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "SESSION_NOT_FOUND"},
        )
    except PinVerificationFailed as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": "PIN_VERIFICATION_FAILED",
                "attempts_remaining": e.attempts_remaining,
            },
        )
    except PinLocked as e:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail={
                "error": "PIN_LOCKED",
                "lock_duration_minutes": e.lock_duration_minutes,
            },
        )


@router.post(
    "/{session_id}/terminate",
    response_model=SessionResponseDTO,
    summary="Terminate Session",
    description="Terminate session with audit logging",
    dependencies=[
        Depends(require_scope("ussd:sessions:write")),
    ],
)
@with_rate_limit(requests=50, window=60)
async def terminate_session(
    session_id: UUID,
    request: TerminateRequest,
    token: TokenPayload = Depends(RequireAuth),
    handler: TerminateSessionHandler = Depends(get_terminate_handler),
):
    """
    Terminate USSD session with full audit trail.
    
    **Authentication:** Requires JWT with `ussd:sessions:write` scope
    **Rate Limit:** 50 requests per minute
    **Audit:** Complete session audit trail preserved
    
    **Termination Reasons:**
    - user_ended: User chose to exit
    - auto_timeout: Session timed out
    - error_occurred: Error during processing
    - fraud_detected: Fraud was detected
    - sim_swap_detected: SIM swap detected
    - admin_terminated: Admin forced termination
    - max_pin_attempts: Too many PIN failures
    
    **Post-Termination:**
    - Session is finalized
    - Audit trail is sealed
    - Hash chain is completed
    - Security events are logged
    """
    try:
        command = TerminateSessionCommand(
            session_id=session_id,
            reason=SessionTerminationReason(request.reason),
            terminated_by=request.terminated_by or str(token.user_id),
            application_id=token.application_id,
        )
        
        session = await handler.handle(command)
        
        return SessionResponseDTO(
            session_id=str(session.session_id),
            session_code=session.session_code,
            msisdn=None,  # Masked on termination
            status=session.status.value,
            menu_state=session.context.menu_state,
            is_finalized=session.is_finalized,
            is_completed=session.is_completed,
            language_code=session.context.language_code,
            started_at=session.started_at.isoformat(),
            expires_at=session.get_effective_timeout().isoformat() if not session.ended_at else None,
            last_activity_at=session.last_activity_at.isoformat(),
            fraud_score=session.fraud_score,
            is_suspicious=session.is_suspicious,
            device_type=session.context.device_type,
            network_operator=session.context.network_operator,
            country_code=session.context.country_code,
            session_hash=session.session_hash[:16] + "..." if session.session_hash else None,
        )
        
    except SessionNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "SESSION_NOT_FOUND"},
        )


@router.post(
    "/{session_id}/flag-suspicious",
    summary="Flag Suspicious",
    description="Flag session as suspicious (security endpoint)",
    dependencies=[
        Depends(require_scope("ussd:sessions:admin")),
    ],
)
@with_rate_limit(requests=20, window=60)
async def flag_suspicious(
    session_id: UUID,
    request: FlagSuspiciousRequest,
    token: TokenPayload = Depends(RequireAuth),
    handler: FlagSuspiciousSessionHandler = Depends(get_flag_suspicious_handler),
):
    """
    Flag session as suspicious for fraud investigation.
    
    **Authentication:** Requires JWT with `ussd:sessions:admin` scope
    **Rate Limit:** 20 requests per minute
    **Audit:** Security event generated
    
    **Use Cases:**
    - Fraud detection system integration
    - Manual security review
    - Unusual behavior detection
    - Compliance monitoring
    
    **Actions:**
    - Updates fraud score
    - Sets suspicious flag
    - Generates security event
    - May trigger automated response
    """
    try:
        command = FlagSuspiciousSessionCommand(
            session_id=session_id,
            reason=request.reason,
            fraud_score=request.fraud_score,
            application_id=token.application_id,
        )
        
        session = await handler.handle(command)
        
        return {
            "session_id": str(session_id),
            "flagged": True,
            "fraud_score": session.fraud_score,
            "is_suspicious": session.is_suspicious,
        }
        
    except SessionNotFound:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "SESSION_NOT_FOUND"},
        )


@router.get(
    "/{session_id}",
    response_model=SessionResponseDTO,
    summary="Get Session",
    description="Get session by ID (PII masked)",
    dependencies=[
        Depends(require_scope("ussd:sessions:read")),
    ],
)
@with_rate_limit(requests=100, window=60)
async def get_session(
    session_id: UUID,
    token: TokenPayload = Depends(RequireAuth),
    uow: UnitOfWork = Depends(get_unit_of_work),
):
    """
    Get session details (PII masked for security).
    
    **Authentication:** Requires JWT with `ussd:sessions:read` scope
    **Rate Limit:** 100 requests per minute
    
    **Security:**
    - MSISDN is always masked
    - Enforces RLS policies via token.application_id
    - Returns complete session state
    """
    session = await uow.sessions.get_by_id(session_id, token.application_id)
    
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "SESSION_NOT_FOUND"},
        )
    
    return SessionResponseDTO(
        session_id=str(session.session_id),
        session_code=session.session_code,
        msisdn=session._mask_msisdn(session.msisdn) if session.msisdn else None,
        status=session.status.value,
        menu_state=session.context.menu_state,
        is_finalized=session.is_finalized,
        is_completed=session.is_completed,
        language_code=session.context.language_code,
        started_at=session.started_at.isoformat(),
        expires_at=session.get_effective_timeout().isoformat(),
        last_activity_at=session.last_activity_at.isoformat(),
        fraud_score=session.fraud_score,
        is_suspicious=session.is_suspicious,
        device_type=session.context.device_type,
        network_operator=session.context.network_operator,
        country_code=session.context.country_code,
        session_hash=session.session_hash[:16] + "..." if session.session_hash else None,
    )


@router.get(
    "/{session_id}/history",
    response_model=list[SessionHistoryDTO],
    summary="Get Session History",
    description="Get audit trail of session interactions",
    dependencies=[
        Depends(require_scope("ussd:sessions:read")),
    ],
)
@with_rate_limit(requests=50, window=60)
async def get_session_history(
    session_id: UUID,
    token: TokenPayload = Depends(RequireAuth),
    limit: int = 100,
    uow: UnitOfWork = Depends(get_unit_of_work),
):
    """
    Get session interaction history (audit trail).
    
    **Authentication:** Requires JWT with `ussd:sessions:read` scope
    **Rate Limit:** 50 requests per minute
    
    **Security:**
    - Verifies session belongs to the application
    - PIN inputs are masked
    - Complete audit trail for compliance
    
    **Compliance:**
    - SOC 2: Complete audit trail
    - PCI DSS: Access logging
    - GDPR: Data retention policies
    """
    # Verify session belongs to this application
    session = await uow.sessions.get_by_id(session_id, token.application_id)
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "SESSION_NOT_FOUND"},
        )
    
    history = await uow.session_history.get_by_session(session_id, limit)
    
    return [
        SessionHistoryDTO(
            history_id=str(entry.history_id),
            interaction_type=entry.interaction_type,
            menu_id=entry.menu_id,
            user_input=entry.user_input,
            system_response=entry.system_response,
            from_menu=entry.from_menu,
            to_menu=entry.to_menu,
            navigation_action=entry.navigation_action,
            processing_time_ms=entry.processing_time_ms,
            created_at=entry.created_at.isoformat(),
        )
        for entry in history
    ]


@router.get(
    "/{session_id}/events",
    response_model=list[SessionEventDTO],
    summary="Get Security Events",
    description="Get security events for session",
    dependencies=[
        Depends(require_scope("ussd:sessions:read")),
    ],
)
@with_rate_limit(requests=50, window=60)
async def get_session_events(
    session_id: UUID,
    token: TokenPayload = Depends(RequireAuth),
    severity: Optional[str] = None,
    limit: int = 100,
    uow: UnitOfWork = Depends(get_unit_of_work),
):
    """
    Get security events for session (SIEM integration).
    
    **Authentication:** Requires JWT with `ussd:sessions:read` scope
    **Rate Limit:** 50 requests per minute
    
    **Severity Levels:**
    - LOW: Informational
    - MEDIUM: Warning
    - HIGH: Critical
    - CRITICAL: Immediate action required
    
    **Integration:**
    - Splunk
    - ELK Stack
    - Custom SIEM solutions
    """
    from ussd_ledger.domain.ussd.enums import EventSeverity
    
    # Verify session belongs to this application
    session = await uow.sessions.get_by_id(session_id, token.application_id)
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "SESSION_NOT_FOUND"},
        )
    
    event_severity = None
    if severity:
        try:
            event_severity = EventSeverity(severity)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid severity: {severity}. Valid: LOW, MEDIUM, HIGH, CRITICAL",
            )
    
    events = await uow.session_events.get_by_session(session_id, event_severity, limit)
    
    return [
        SessionEventDTO(
            event_id=str(event.event_id),
            event_type=event.event_type,
            event_severity=event.event_severity,
            event_description=event.event_description,
            event_hash=event.event_hash,
            event_data=event.event_data,
            created_at=event.created_at.isoformat(),
        )
        for event in events
    ]


# =============================================================================
# Migration Guide
# =============================================================================
"""
MIGRATION GUIDE: Original ussd.py -> ussd_secured.py

1. Replace imports in main.py:
   FROM: from ussd_ledger.interfaces.api.routes import ussd
   TO:   from ussd_ledger.interfaces.api.routes import ussd_secured as ussd

2. Update JWT scope requirements:
   - ussd:sessions:create - Create sessions
   - ussd:sessions:read - Read session data
   - ussd:sessions:write - Process input, navigate, terminate
   - ussd:sessions:admin - Flag suspicious, admin operations
   - ussd:pin:verify - PIN verification

3. Client applications need to:
   - Include Authorization: Bearer <token> header
   - Remove X-Application-ID header (now from JWT)
   - Handle 429 status for rate limiting
   - Handle 401/403 for auth failures

4. Backward compatibility:
   - Original ussd.py remains for gradual migration
   - Both can be mounted at different prefixes during transition

5. Enterprise features available:
   - JWT authentication
   - Rate limiting per endpoint
   - Enhanced audit logging
   - Scope-based authorization
"""
