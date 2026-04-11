"""
================================================================================
MODULE: auth
PURPOSE: Authentication API routes for JWT token management
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - fastapi
    - pydantic
    - bcrypt
    - ussd_ledger.infrastructure.security.auth
    - ussd_ledger.interfaces.api.dependencies

SECURITY CLASSIFICATION: Internal/Confidential

Provides endpoints for:
- User login (token generation) with bcrypt password hashing
- Token refresh with rotation
- Token verification
- Logout (token revocation)

Security Features:
- Account lockout after 5 failed attempts
- Secure bcrypt password verification
- Token scope management
- Failed attempt tracking

Compliance: PCI DSS 4.0 Req 8.2.3 (Password Security)
================================================================================
"""

from datetime import datetime, timedelta, timezone
from typing import List, Optional
from uuid import UUID

import bcrypt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field

from ussd_ledger.infrastructure.security.auth import (
    AuthResult,
    AuthScope,
    AuthService,
    InvalidCredentialsError,
    TokenPayload,
    get_auth_service,
)
from ussd_ledger.infrastructure.observability.audit_logger import get_audit_logger
from ussd_ledger.interfaces.api.dependencies import Container, get_container
from ussd_ledger.interfaces.api.middleware.auth import RequireAuth
from ussd_ledger.interfaces.api.middleware.rate_limit import RateLimiter, get_default_limiter

router = APIRouter(tags=["Authentication"])

# Rate limiter for auth endpoints (10 requests per minute)
_auth_limiter = get_default_limiter()


async def rate_limit_auth(request: Request):
    """Rate limiting dependency for auth endpoints (10/min)."""
    allowed, headers = await _auth_limiter.is_allowed(
        request, 
        custom_key=f"auth:{request.client.host if request.client else 'unknown'}"
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please try again later.",
            headers={"Retry-After": "60"},
        )


class LoginRequest(BaseModel):
    """Login request."""
    
    email: EmailStr = Field(..., description="User email")
    password: str = Field(..., min_length=8, max_length=128, description="User password")
    application_id: UUID = Field(..., description="Application ID")
    mfa_token: Optional[str] = Field(None, description="MFA token if required")


class LoginResponse(BaseModel):
    """Login response with tokens."""
    
    access_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int
    scopes: List[str]


class RefreshRequest(BaseModel):
    """Token refresh request."""
    
    refresh_token: str = Field(..., description="Valid refresh token")


class VerifyResponse(BaseModel):
    """Token verification response."""
    
    valid: bool
    user_id: Optional[UUID] = None
    application_id: Optional[UUID] = None
    email: Optional[str] = None
    roles: List[str] = Field(default_factory=list)
    scopes: List[str] = Field(default_factory=list)
    expires_at: Optional[str] = None


class TokenInfoResponse(BaseModel):
    """Token information response."""
    
    user_id: UUID
    application_id: UUID
    email: str
    roles: List[str]
    scopes: List[str]
    permissions: List[str]
    issued_at: str
    expires_at: str


@router.post(
    "/login",
    response_model=LoginResponse,
    summary="User Login",
    description="Authenticate user with bcrypt password verification. Rate limited to 10/min.",
)
async def login(
    request: Request,
    login_request: LoginRequest,
    auth_service: AuthService = Depends(get_auth_service),
    container: Container = Depends(get_container),
):
    # Apply rate limiting
    await rate_limit_auth(request)
    """Authenticate user and generate tokens.
    
    Verifies user credentials against database with secure bcrypt hashing.
    Checks account status and enforces rate limiting.
    """
    audit_logger = get_audit_logger()
    
    # Get user from database
    async with container.unit_of_work as uow:
        user = await uow.users.get_by_email(login_request.email)
        
        if not user:
            # Audit log failed login
            await audit_logger.log_security_event(
                event_type="LOGIN_FAILED",
                application_id=str(login_request.application_id),
                details={"reason": "user_not_found", "email": login_request.email},
                ip_address=request.client.host if request.client else None,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )
        
        # Check if account is locked
        if user.get("locked_until") and user["locked_until"] > datetime.now(timezone.utc):
            await audit_logger.log_security_event(
                event_type="LOGIN_BLOCKED",
                user_id=str(user["user_id"]),
                application_id=str(login_request.application_id),
                details={"reason": "account_locked", "locked_until": user["locked_until"].isoformat()},
                ip_address=request.client.host if request.client else None,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Account locked until {user['locked_until'].isoformat()}",
            )
        
        # Check if MFA is required
        if user.get("mfa_enabled") and not login_request.mfa_token:
            return LoginResponse(
                access_token="",
                refresh_token="",
                token_type="mfa_required",
                expires_in=0,
                scopes=["mfa_pending"],
            )
        
        # Verify MFA token if enabled
        if user.get("mfa_enabled") and login_request.mfa_token:
            from ussd_ledger.infrastructure.security.mfa_service import get_mfa_service
            
            mfa_service = get_mfa_service()
            user_id = user["user_id"]
            
            # Try TOTP verification first
            mfa_result = await mfa_service.verify_totp(user_id, login_request.mfa_token)
            
            # If TOTP fails, try backup code
            if not mfa_result.success:
                mfa_result = await mfa_service.verify_backup_code(user_id, login_request.mfa_token)
            
            if not mfa_result.success:
                # Increment failed attempts
                failed_attempts = user.get("failed_attempts", 0) + 1
                locked_until = None
                
                if failed_attempts >= 5:
                    locked_until = datetime.now(timezone.utc) + timedelta(minutes=30)
                
                await uow.users.update_failed_attempts(
                    user_id, 
                    failed_attempts,
                    locked_until
                )
                
                await audit_logger.log_security_event(
                    event_type="LOGIN_FAILED",
                    user_id=str(user_id),
                    application_id=str(login_request.application_id),
                    details={
                        "reason": "mfa_verification_failed",
                        "method": mfa_result.method,
                        "message": mfa_result.message,
                    },
                    ip_address=request.client.host if request.client else None,
                )
                
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail={
                        "error": "MFA_VERIFICATION_FAILED",
                        "message": mfa_result.message,
                        "remaining_attempts": mfa_result.remaining_attempts,
                    },
                    headers={"WWW-Authenticate": "Bearer"},
                )
        
        # Verify password using bcrypt
        stored_hash = user.get("password_hash")
        if not stored_hash or not bcrypt.checkpw(
            login_request.password.encode(), 
            stored_hash.encode()
        ):
            # Increment failed attempts
            failed_attempts = user.get("failed_attempts", 0) + 1
            locked_until = None
            
            if failed_attempts >= 5:
                locked_until = datetime.now(timezone.utc) + timedelta(minutes=30)
            
            await uow.users.update_failed_attempts(
                user["user_id"], 
                failed_attempts,
                locked_until
            )
            
            await audit_logger.log_security_event(
                event_type="LOGIN_FAILED",
                user_id=str(user["user_id"]),
                application_id=str(login_request.application_id),
                details={"reason": "invalid_password", "attempts": failed_attempts},
                ip_address=request.client.host if request.client else None,
            )
            
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )
        
        # Reset failed attempts on successful login
        await uow.users.reset_failed_attempts(user["user_id"])
        
        # Get user roles and permissions from database
        roles = user.get("roles", ["user"])
        permissions = user.get("permissions", [])
        
        # Build scopes based on roles
        scopes = []
        if "admin" in roles:
            scopes.append(AuthScope.ADMIN.value)
        if "user" in roles:
            scopes.extend([
                AuthScope.READ_ACCOUNTS.value,
                AuthScope.READ_TRANSACTIONS.value,
                AuthScope.READ_USSD.value,
                AuthScope.WRITE_USSD.value,
            ])
    
    # Authenticate
    result = auth_service.authenticate(
        user_id=user["user_id"],
        application_id=login_request.application_id,
        email=login_request.email,
        roles=roles,
        scopes=scopes,
        permissions=permissions,
    )
    
    # Audit log successful login
    await audit_logger.log_security_event(
        event_type="LOGIN_SUCCESS",
        user_id=str(user["user_id"]),
        application_id=str(login_request.application_id),
        details={"roles": roles, "scopes": scopes},
        ip_address=request.client.host if request.client else None,
    )
    
    return LoginResponse(
        access_token=result.access_token,
        refresh_token=result.refresh_token,
        token_type=result.token_type,
        expires_in=result.expires_in,
        scopes=result.scopes,
    )


@router.post(
    "/refresh",
    response_model=LoginResponse,
    summary="Refresh Token",
    description="Refresh access token using valid refresh token. Rate limited to 10/min.",
)
async def refresh_token(
    request: Request,
    refresh_req: RefreshRequest,
    auth_service: AuthService = Depends(get_auth_service),
    container: Container = Depends(get_container),
):
    # Apply rate limiting
    await rate_limit_auth(request)
    """Refresh access token using refresh token.
    
    Validates refresh token and issues new access/refresh tokens.
    """
    audit_logger = get_audit_logger()
    
    try:
        # Verify refresh token
        payload = auth_service.verify_token(refresh_req.refresh_token, token_type="refresh")
        
        # Get current user data from database
        async with container.unit_of_work as uow:
            user = await uow.users.get_by_id(payload.user_id)
            
            if not user:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="User not found",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            
            # Get user roles and permissions
            roles = user.get("roles", ["user"])
            permissions = user.get("permissions", [])
            
            # Build scopes based on roles
            scopes = []
            if "admin" in roles:
                scopes.append(AuthScope.ADMIN.value)
            if "user" in roles:
                scopes.extend([
                    AuthScope.READ_ACCOUNTS.value,
                    AuthScope.READ_TRANSACTIONS.value,
                    AuthScope.READ_USSD.value,
                    AuthScope.WRITE_USSD.value,
                ])
        
        # Generate new tokens
        result = auth_service.authenticate(
            user_id=payload.user_id,
            application_id=payload.application_id,
            email=user.get("email", payload.email),
            roles=roles,
            scopes=scopes,
            permissions=permissions,
        )
        
        # Audit log token refresh
        await audit_logger.log_security_event(
            event_type="TOKEN_REFRESH",
            user_id=str(payload.user_id),
            application_id=str(payload.application_id),
            details={"token_type": "refresh"},
            ip_address=request.client.host if request.client else None,
        )
        
        return LoginResponse(
            access_token=result.access_token,
            refresh_token=result.refresh_token,
            token_type=result.token_type,
            expires_in=result.expires_in,
            scopes=result.scopes,
        )
        
    except HTTPException:
        raise
    except Exception as e:
        await audit_logger.log_security_event(
            event_type="TOKEN_REFRESH_FAILED",
            details={"error": str(e)},
            ip_address=request.client.host if request.client else None,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
            headers={"WWW-Authenticate": "Bearer"},
        )


@router.post(
    "/verify",
    response_model=VerifyResponse,
    summary="Verify Token",
    description="Verify access token validity and return payload information.",
)
async def verify_token_endpoint(
    token: str,
    auth_service: AuthService = Depends(get_auth_service),
):
    """Verify access token and return payload information."""
    try:
        payload = auth_service.verify_token(token)
        
        return VerifyResponse(
            valid=True,
            user_id=payload.user_id,
            application_id=payload.application_id,
            email=payload.email,
            roles=payload.roles,
            scopes=payload.scopes,
            expires_at=payload.exp.isoformat(),
        )
        
    except Exception:
        return VerifyResponse(
            valid=False,
            roles=[],
            scopes=[],
        )


@router.get("/me", response_model=TokenInfoResponse)
async def get_current_user_info(
    token_payload: TokenPayload = Depends(RequireAuth),
):
    """Get current user information from token.
    
    Requires valid access token.
    """
    return TokenInfoResponse(
        user_id=token_payload.user_id,
        application_id=token_payload.application_id,
        email=token_payload.email,
        roles=token_payload.roles,
        scopes=token_payload.scopes,
        permissions=token_payload.permissions,
        issued_at=token_payload.iat.isoformat(),
        expires_at=token_payload.exp.isoformat(),
    )


@router.post(
    "/logout",
    summary="Logout",
    description="Logout user and revoke token. Adds token to revocation list.",
)
async def logout(
    request: Request,
    token_payload: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """Logout user (revoke token).
    
    Adds token JTI to revocation list in Redis with TTL matching token expiry.
    Clears any session data and logs logout event.
    """
    audit_logger = get_audit_logger()
    
    try:
        # Calculate TTL for the revoked token
        now = datetime.now(timezone.utc)
        ttl_seconds = int((token_payload.exp - now).total_seconds())
        
        if ttl_seconds > 0:
            # Add token JTI to revocation list in Redis
            if container.redis:
                revoke_key = f"token:revoked:{token_payload.jti}"
                await container.redis.setex(revoke_key, ttl_seconds, "revoked")
        
        # Log logout event
        await audit_logger.log_security_event(
            event_type="LOGOUT",
            user_id=str(token_payload.user_id),
            application_id=str(token_payload.application_id),
            details={"token_jti": token_payload.jti},
            ip_address=request.client.host if request.client else None,
        )
        
        return {
            "message": "Successfully logged out",
            "token_jti": token_payload.jti,
            "revoked_until": token_payload.exp.isoformat(),
        }
    except Exception as e:
        await audit_logger.log_security_event(
            event_type="LOGOUT_ERROR",
            user_id=str(token_payload.user_id),
            details={"error": str(e)},
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error during logout",
        )


# =============================================================================
# MFA Endpoints
# =============================================================================

class MfaEnrollRequest(BaseModel):
    """MFA enrollment request."""
    
    method: str = Field(..., pattern=r'^(totp|sms)$', description="MFA method to enroll")
    phone_number: Optional[str] = Field(None, description="Required for SMS method (E.164 format)")


class MfaEnrollResponse(BaseModel):
    """MFA enrollment response."""
    
    status: str
    method: str
    provisioning_uri: Optional[str] = None  # For TOTP QR code
    secret: Optional[str] = None  # For TOTP manual entry
    message: str


class MfaVerifyEnrollRequest(BaseModel):
    """MFA enrollment verification request."""
    
    method: str = Field(..., pattern=r'^(totp|sms)$')
    code: str = Field(..., min_length=6, max_length=8, description="Verification code")


class MfaStatusResponse(BaseModel):
    """MFA status response."""
    
    enabled: bool
    methods: List[str]
    enrolled_at: Optional[str] = None


@router.post(
    "/mfa/enroll",
    response_model=MfaEnrollResponse,
    summary="Enroll MFA",
    description="Start MFA enrollment process for TOTP or SMS.",
)
async def enroll_mfa(
    request: Request,
    enroll_request: MfaEnrollRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """Enroll in MFA.
    
    For TOTP: Returns provisioning URI for QR code generation.
    For SMS: Sends verification code to provided phone number.
    """
    from ussd_ledger.infrastructure.security.mfa_service import get_mfa_service, MfaMethod
    
    audit_logger = get_audit_logger()
    mfa_service = get_mfa_service()
    
    try:
        if enroll_request.method == "totp":
            # Enroll in TOTP
            secret, uri = await mfa_service.enroll_totp(
                token_payload.user_id,
                token_payload.email,
            )
            
            return MfaEnrollResponse(
                status="pending_verification",
                method="totp",
                provisioning_uri=uri,
                secret=secret,  # User can also manually enter this
                message="Scan QR code with authenticator app and verify with code",
            )
            
        elif enroll_request.method == "sms":
            if not enroll_request.phone_number:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="phone_number required for SMS enrollment",
                )
            
            # Enroll in SMS
            result = await mfa_service.enroll_sms(
                token_payload.user_id,
                enroll_request.phone_number,
            )
            
            return MfaEnrollResponse(
                status="pending_verification",
                method="sms",
                message=result.message,
            )
        
    except HTTPException:
        raise
    except Exception as e:
        await audit_logger.log_security_event(
            event_type="MFA_ENROLL_FAILED",
            user_id=str(token_payload.user_id),
            details={"error": str(e), "method": enroll_request.method},
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="MFA enrollment failed",
        )


@router.post(
    "/mfa/verify-enrollment",
    response_model=dict,
    summary="Verify MFA Enrollment",
    description="Verify MFA enrollment with code from authenticator app or SMS.",
)
async def verify_mfa_enrollment(
    request: Request,
    verify_request: MfaVerifyEnrollRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """Verify MFA enrollment."""
    from ussd_ledger.infrastructure.security.mfa_service import get_mfa_service, MfaMethod
    
    audit_logger = get_audit_logger()
    mfa_service = get_mfa_service()
    
    try:
        if verify_request.method == "totp":
            result = await mfa_service.verify_totp_enrollment(
                token_payload.user_id,
                verify_request.code,
            )
        else:  # sms
            result = await mfa_service.verify_sms(
                token_payload.user_id,
                verify_request.code,
            )
        
        if not result.success:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error": "VERIFICATION_FAILED",
                    "message": result.message,
                    "remaining_attempts": result.remaining_attempts,
                },
            )
        
        # Update user record to enable MFA
        async with container.unit_of_work as uow:
            await uow.users.update_mfa_status(
                token_payload.user_id,
                enabled=True,
                method=verify_request.method,
            )
        
        await audit_logger.log_security_event(
            event_type="MFA_ENROLL_COMPLETE",
            user_id=str(token_payload.user_id),
            details={"method": verify_request.method},
        )
        
        return {
            "status": "enrolled",
            "method": verify_request.method,
            "message": "MFA enrollment completed successfully. Save your backup codes!",
        }
        
    except HTTPException:
        raise
    except Exception as e:
        await audit_logger.log_security_event(
            event_type="MFA_VERIFICATION_FAILED",
            user_id=str(token_payload.user_id),
            details={"error": str(e)},
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="MFA verification failed",
        )


@router.get(
    "/mfa/status",
    response_model=MfaStatusResponse,
    summary="MFA Status",
    description="Get current MFA enrollment status.",
)
async def get_mfa_status(
    token_payload: TokenPayload = Depends(RequireAuth),
):
    """Get MFA enrollment status."""
    from ussd_ledger.infrastructure.security.mfa_service import get_mfa_service
    
    mfa_service = get_mfa_service()
    enrollment = await mfa_service.get_enrollment_status(token_payload.user_id)
    
    if not enrollment or enrollment.status.value != "enrolled":
        return MfaStatusResponse(
            enabled=False,
            methods=[],
        )
    
    return MfaStatusResponse(
        enabled=True,
        methods=[m.value for m in enrollment.methods],
        enrolled_at=enrollment.verified_at.isoformat() if enrollment.verified_at else None,
    )


@router.post(
    "/mfa/disable",
    summary="Disable MFA",
    description="Disable MFA for the user. Requires verification code.",
)
async def disable_mfa(
    request: Request,
    code: str,
    token_payload: TokenPayload = Depends(RequireAuth),
    container: Container = Depends(get_container),
):
    """Disable MFA."""
    from ussd_ledger.infrastructure.security.mfa_service import get_mfa_service
    
    audit_logger = get_audit_logger()
    mfa_service = get_mfa_service()
    
    try:
        result = await mfa_service.disable_mfa(token_payload.user_id, code)
        
        if not result.success:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error": "VERIFICATION_FAILED",
                    "message": result.message,
                },
            )
        
        # Update user record
        async with container.unit_of_work as uow:
            await uow.users.update_mfa_status(
                token_payload.user_id,
                enabled=False,
                method=None,
            )
        
        await audit_logger.log_security_event(
            event_type="MFA_DISABLED",
            user_id=str(token_payload.user_id),
        )
        
        return {
            "status": "disabled",
            "message": "MFA has been disabled for your account",
        }
        
    except HTTPException:
        raise
    except Exception as e:
        await audit_logger.log_security_event(
            event_type="MFA_DISABLE_FAILED",
            user_id=str(token_payload.user_id),
            details={"error": str(e)},
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to disable MFA",
        )
