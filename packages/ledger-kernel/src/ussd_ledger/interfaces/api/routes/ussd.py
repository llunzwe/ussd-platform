"""USSD API routes - Legacy version with header-based authentication.

This is the LEGACY version of USSD routes that uses X-Application-ID header
for authentication. For enterprise deployments, use ussd_secured.py instead
which provides JWT authentication and rate limiting.

Endpoints:
- POST /sessions - Create session with encryption
- POST /sessions/{id}/input - Process input with fraud detection
- POST /sessions/{id}/navigate - Navigate menu states
- POST /sessions/{id}/verify-pin - PIN verification with attempt tracking
- POST /sessions/{id}/terminate - Terminate with audit
- GET /sessions/{id} - Get session (masked)
- GET /sessions/{id}/history - Get audit trail
- GET /sessions/{id}/events - Get security events

All endpoints enforce:
- Application context for RLS
- Input validation
- Security logging
- Device fingerprinting
- Fraud detection

Security Features:
- MSISDN encryption at rest
- Session timeout handling
- PIN verification with attempt tracking
- Suspicious activity flagging
- PII masking in responses

Example Usage:
    # Create a session
    POST /sessions
    Headers: X-Application-ID: <your-app-id>
    Body: {
        "msisdn": "+254712345678",
        "shortcode": "*123#",
        "device_type": "feature_phone"
    }
    
    # Process input
    POST /sessions/{id}/input
    Headers: X-Application-ID: <your-app-id>
    Body: {"user_input": "1"}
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
from ussd_ledger.interfaces.api.dependencies import get_encryption_service, get_unit_of_work

router = APIRouter(tags=["USSD Sessions"])


# =============================================================================
# Request/Response Models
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
            "country_code": "KE"
        }
    """
    
    msisdn: str = Field(
        ..., 
        description="Phone number in E.164 format (+XXXXXXXXXXX)",
        examples=["+254712345678", "+233241234567", "+1234567890"]
    )
    shortcode: str = Field(
        ..., 
        description="USSD shortcode (e.g., *123#)",
        examples=["*123#", "*713*1234", "*384*1#"]
    )
    operator_code: Optional[str] = Field(
        None, 
        description="Mobile network operator code",
        examples=["SAF", "MTN", "VDF"]
    )
    network_operator: Optional[str] = Field(
        None, 
        description="Network operator name",
        examples=["Safaricom", "MTN Ghana", "Vodafone"]
    )
    device_type: str = Field(
        "feature_phone", 
        description="Device type",
        examples=["feature_phone", "smartphone", "tablet"]
    )
    language_code: str = Field(
        "en", 
        description="ISO 639-1 language code",
        examples=["en", "sw", "fr", "es"]
    )
    country_code: Optional[str] = Field(
        None, 
        description="ISO 3166-1 alpha-2 country code",
        examples=["KE", "GH", "NG", "US"]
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
    
    The MSISDN is masked for privacy protection.
    """
    
    session_id: str = Field(..., description="Unique session identifier")
    session_code: str = Field(..., description="Human-readable session code")
    msisdn: Optional[str] = Field(None, description="Masked phone number (e.g., +2547****5678)")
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
    """Process USSD input request.
    
    Example:
        {"user_input": "1"}  # Select option 1
        {"user_input": "1234"}  # Enter PIN
        {"user_input": "500"}  # Enter amount
    """
    
    user_input: str = Field(
        ..., 
        min_length=1, 
        max_length=100,
        description="User input (menu selection, PIN, amount, etc.)",
        examples=["1", "2", "1234", "500", "*"]
    )


class ProcessInputResponse(BaseModel):
    """Process input response.
    
    Contains the USSD text to display to the user.
    """
    
    session_id: str = Field(..., description="Session identifier")
    text: str = Field(..., description="USSD text to display")
    status: str = Field(..., description="Session status")
    current_state: str = Field(..., description="Current menu state")
    input_type: str = Field(..., description="Type of input expected")
    terminate_session: bool = Field(..., description="Whether to terminate session")


class NavigateRequest(BaseModel):
    """Navigate menu request.
    
    Example:
        {"to_menu": "balance_check", "navigation_action": "NEXT"}
        {"to_menu": "main_menu", "navigation_action": "BACK"}
    """
    
    to_menu: str = Field(..., description="Target menu state")
    navigation_action: str = Field(
        "NEXT", 
        pattern="^(NEXT|BACK|HOME|END)$",
        description="Navigation action type"
    )
    user_input: Optional[str] = Field(None, description="Optional user input")


class VerifyPinRequest(BaseModel):
    """PIN verification request.
    
    Example:
        {"pin": "1234", "account_id": "uuid-here"}
    """
    
    pin: str = Field(
        ..., 
        min_length=4, 
        max_length=8,
        pattern=r"^\d{4,8}$",
        description="PIN (4-8 digits)",
        examples=["1234", "0000"]
    )
    account_id: UUID = Field(..., description="Account identifier")


class VerifyPinResponse(BaseModel):
    """PIN verification response."""
    
    verified: bool = Field(..., description="Whether PIN was verified successfully")
    session_id: str = Field(..., description="Session identifier")
    attempts_remaining: Optional[int] = Field(None, description="Remaining attempts if failed")
    locked: bool = Field(False, description="Whether PIN is locked")


class TerminateRequest(BaseModel):
    """Terminate session request.
    
    Example:
        {"reason": "user_ended"}
        {"reason": "fraud_detected", "terminated_by": "security_system"}
    """
    
    reason: str = Field(
        ..., 
        pattern="^(user_ended|auto_timeout|error_occurred|fraud_detected|sim_swap_detected|admin_terminated|max_pin_attempts)$",
        description="Termination reason"
    )
    terminated_by: Optional[str] = Field(None, description="Who/what terminated the session")


class FlagSuspiciousRequest(BaseModel):
    """Flag session as suspicious request.
    
    Example:
        {"reason": "unusual_location", "fraud_score": 75}
    """
    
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
    processing_time_ms: Optional[int] = Field(None, description="Processing time in milliseconds")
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
# API Endpoints
# =============================================================================

@router.post(
    "",
    response_model=SessionResponseDTO,
    status_code=status.HTTP_201_CREATED,
    summary="Create USSD Session",
    description="Create a new USSD session with encryption and device fingerprinting",
    responses={
        201: {
            "description": "Session created successfully",
            "content": {
                "application/json": {
                    "example": {
                        "session_id": "550e8400-e29b-41d4-a716-446655440000",
                        "session_code": "USSD-123456",
                        "msisdn": "+2547****5678",
                        "status": "active",
                        "menu_state": "welcome",
                        "is_finalized": False,
                        "is_completed": False,
                        "language_code": "en",
                        "started_at": "2026-04-08T14:52:57Z",
                        "expires_at": "2026-04-08T15:07:57Z",
                        "last_activity_at": "2026-04-08T14:52:57Z",
                        "fraud_score": 0,
                        "is_suspicious": False,
                        "device_type": "feature_phone",
                        "network_operator": "Safaricom",
                        "country_code": "KE",
                        "session_hash": "a1b2c3d4e5f6..."
                    }
                }
            }
        },
        403: {"description": "Device blacklisted or SIM swap detected"},
        429: {"description": "Rate limit exceeded (max sessions or velocity)"},
    }
)
async def create_session(
    request: CreateSessionRequest,
    x_application_id: UUID = Header(..., description="Application ID for RLS"),
    x_source_ip: Optional[str] = Header(None, description="Client IP address"),
    handler: CreateSessionHandler = Depends(get_create_session_handler),
):
    """
    Create a new USSD session with enterprise security.
    
    This endpoint creates a new USSD session for a user. It performs:
    - MSISDN encryption at rest
    - Device fingerprinting
    - Velocity limit checking
    - Fraud detection
    - Hash chain establishment
    
    **Required Headers:**
    - X-Application-ID: Your application UUID for RLS
    
    **Security:**
    - MSISDN is encrypted before storage
    - Device identifiers are hashed
    - Fraud score is calculated
    - Session is subject to velocity limits
    """
    try:
        command = CreateSessionCommand(
            msisdn=request.msisdn,
            shortcode=request.shortcode,
            application_id=x_application_id,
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
    responses={
        200: {
            "description": "Input processed successfully",
            "content": {
                "application/json": {
                    "example": {
                        "session_id": "550e8400-e29b-41d4-a716-446655440000",
                        "text": "Your balance is KES 5,000.00\n\n0. Exit",
                        "status": "active",
                        "current_state": "balance_display",
                        "input_type": "text",
                        "terminate_session": False
                    }
                }
            }
        },
        404: {"description": "Session not found"},
        410: {"description": "Session expired"},
        403: {"description": "Fraud detected"},
    }
)
async def process_input(
    session_id: UUID,
    request: ProcessInputRequest,
    x_application_id: UUID = Header(..., description="Application ID for RLS"),
    handler: ProcessUssdInputHandler = Depends(get_process_input_handler),
):
    """
    Process USSD user input.
    
    This endpoint processes user input for an active session:
    - Validates session is active
    - Checks fraud score
    - Records interaction history (PINs masked)
    - Updates session timeout
    
    **Input Types:**
    - Menu selection: "1", "2", etc.
    - PIN entry: "1234" (masked in logs)
    - Amount entry: "500"
    - Phone number: "+254712345678"
    
    **Security:**
    - PIN inputs are masked in audit logs
    - Fraud detection is applied
    - Session timeout is refreshed
    """
    try:
        command = ProcessUssdInputCommand(
            session_id=session_id,
            user_input=request.user_input,
            application_id=x_application_id,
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
    responses={
        200: {"description": "Navigation successful"},
        404: {"description": "Session not found"},
        410: {"description": "Session expired"},
    }
)
async def navigate(
    session_id: UUID,
    request: NavigateRequest,
    x_application_id: UUID = Header(..., description="Application ID for RLS"),
    handler: NavigateSessionHandler = Depends(get_navigate_handler),
):
    """
    Navigate to a different menu state.
    
    This endpoint allows programmatic navigation between menu states:
    - NEXT: Forward navigation
    - BACK: Back navigation
    - HOME: Return to main menu
    - END: End session
    
    **Navigation Actions:**
    - NEXT: Go to next menu
    - BACK: Return to previous menu
    - HOME: Go to main menu
    - END: Terminate session
    """
    try:
        command = NavigateSessionCommand(
            session_id=session_id,
            to_menu=request.to_menu,
            navigation_action=request.navigation_action,
            user_input=request.user_input,
            application_id=x_application_id,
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
    responses={
        200: {
            "description": "PIN verification result",
            "content": {
                "application/json": {
                    "example": {
                        "verified": True,
                        "session_id": "550e8400-e29b-41d4-a716-446655440000",
                        "attempts_remaining": None,
                        "locked": False
                    }
                }
            }
        },
        401: {"description": "PIN verification failed"},
        423: {"description": "PIN locked"},
        404: {"description": "Session not found"},
    }
)
async def verify_pin(
    session_id: UUID,
    request: VerifyPinRequest,
    x_application_id: UUID = Header(..., description="Application ID for RLS"),
    handler: VerifyPinHandler = Depends(get_verify_pin_handler),
):
    """
    Verify PIN with security checks.
    
    This endpoint verifies a user's PIN:
    - Validates PIN format
    - Tracks failed attempts
    - Locks after 3 consecutive failures
    - Logs security events
    
    **Rate Limiting:**
    - Maximum 3 attempts per minute
    - Account locks for 30 minutes after 3 failures
    
    **Security:**
    - PIN is never logged
    - Attempts are tracked per session
    - Security events are generated for failures
    """
    try:
        command = VerifyPinCommand(
            session_id=session_id,
            pin=request.pin,
            account_id=request.account_id,
            application_id=x_application_id,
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
    responses={
        200: {"description": "Session terminated successfully"},
        404: {"description": "Session not found"},
    }
)
async def terminate_session(
    session_id: UUID,
    request: TerminateRequest,
    x_application_id: UUID = Header(..., description="Application ID for RLS"),
    handler: TerminateSessionHandler = Depends(get_terminate_handler),
):
    """
    Terminate USSD session with full audit trail.
    
    This endpoint terminates a session and records:
    - Termination reason
    - Who/what terminated the session
    - Final session state
    - Audit trail entry
    
    **Termination Reasons:**
    - user_ended: User chose to exit
    - auto_timeout: Session timed out
    - error_occurred: Error during processing
    - fraud_detected: Fraud was detected
    - sim_swap_detected: SIM swap was detected
    - admin_terminated: Admin forced termination
    - max_pin_attempts: Too many failed PIN attempts
    """
    try:
        command = TerminateSessionCommand(
            session_id=session_id,
            reason=SessionTerminationReason(request.reason),
            terminated_by=request.terminated_by,
            application_id=x_application_id,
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
    responses={
        200: {
            "description": "Session flagged successfully",
            "content": {
                "application/json": {
                    "example": {
                        "session_id": "550e8400-e29b-41d4-a716-446655440000",
                        "flagged": True,
                        "fraud_score": 75,
                        "is_suspicious": True
                    }
                }
            }
        },
        404: {"description": "Session not found"},
    }
)
async def flag_suspicious(
    session_id: UUID,
    request: FlagSuspiciousRequest,
    x_application_id: UUID = Header(..., description="Application ID for RLS"),
    handler: FlagSuspiciousSessionHandler = Depends(get_flag_suspicious_handler),
):
    """
    Flag session as suspicious for fraud investigation.
    
    This endpoint is used by security systems to flag sessions
    that show suspicious behavior:
    - Unusual location
    - Velocity violations
    - Device anomalies
    - Behavioral biometrics mismatches
    
    **Security:**
    - Generates security event
    - Updates fraud score
    - May trigger automated responses
    """
    try:
        command = FlagSuspiciousSessionCommand(
            session_id=session_id,
            reason=request.reason,
            fraud_score=request.fraud_score,
            application_id=x_application_id,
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
    responses={
        200: {"description": "Session details retrieved"},
        404: {"description": "Session not found"},
    }
)
async def get_session(
    session_id: UUID,
    x_application_id: UUID = Header(..., description="Application ID for RLS"),
    uow: UnitOfWork = Depends(get_unit_of_work),
):
    """
    Get session details (PII masked for security).
    
    Returns session information with:
    - MSISDN masked (e.g., +2547****5678)
    - Session status
    - Fraud score
    - Device information
    - Timestamps
    
    **Security:**
    - MSISDN is always masked
    - Requires valid application ID
    - Enforces RLS policies
    """
    session = await uow.sessions.get_by_id(session_id, x_application_id)
    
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
    responses={
        200: {"description": "Session history retrieved"},
    }
)
async def get_session_history(
    session_id: UUID,
    x_application_id: UUID = Header(..., description="Application ID for RLS"),
    limit: int = 100,
    uow: UnitOfWork = Depends(get_unit_of_work),
):
    """
    Get session interaction history (audit trail).
    
    Returns the complete audit trail of session interactions:
    - Menu transitions
    - User inputs (PINs masked)
    - System responses
    - Processing times
    - Timestamps
    
    **Security:**
    - PIN inputs are masked
    - Requires valid application ID
    - Limited to 100 entries by default
    """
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
    description="Get security events for session (SIEM integration)",
    responses={
        200: {"description": "Security events retrieved"},
        400: {"description": "Invalid severity filter"},
    }
)
async def get_session_events(
    session_id: UUID,
    x_application_id: UUID = Header(..., description="Application ID for RLS"),
    severity: Optional[str] = None,
    limit: int = 100,
    uow: UnitOfWork = Depends(get_unit_of_work),
):
    """
    Get security events for session (SIEM integration).
    
    Returns security events for monitoring and SIEM integration:
    - PIN failures
    - Fraud detection
    - Suspicious activity
    - Session anomalies
    
    **Severity Levels:**
    - LOW: Informational events
    - MEDIUM: Warning events
    - HIGH: Critical security events
    - CRITICAL: Immediate action required
    
    **Integration:**
    - Compatible with SIEM systems
    - Supports filtering by severity
    - Events are hashed for integrity
    """
    from ussd_ledger.domain.ussd.enums import EventSeverity
    
    event_severity = None
    if severity:
        try:
            event_severity = EventSeverity(severity)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid severity: {severity}. Valid values: LOW, MEDIUM, HIGH, CRITICAL",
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
