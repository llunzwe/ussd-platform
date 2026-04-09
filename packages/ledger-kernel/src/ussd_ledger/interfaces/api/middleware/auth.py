"""
================================================================================
MODULE: auth
PURPOSE: JWT Authentication middleware for FastAPI with RBAC/ABAC support
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - fastapi
    - fastapi.security
    - ussd_ledger.infrastructure.security.auth
    - ussd_ledger.config

SECURITY CLASSIFICATION: Internal/Confidential

Implements:
- JWT token validation on protected routes (ISO 27001 A.9.4.2)
- RLS context setting from token claims
- Permission and scope checking (RBAC/ABAC)
- Automatic token refresh handling
================================================================================
"""

from typing import Optional
from uuid import UUID

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from ussd_ledger.config import get_settings
from ussd_ledger.infrastructure.security.auth import (
    AuthService,
    InvalidTokenError_,
    PermissionChecker,
    RLSContextManager,
    TokenExpiredError,
    TokenPayload,
    get_auth_service,
)

# Security scheme for Swagger UI
security = HTTPBearer(auto_error=False)


class JWTAuthMiddleware:
    """Middleware for JWT authentication and RLS context."""
    
    def __init__(self, auth_service: Optional[AuthService] = None):
        """Initialize middleware.
        
        Args:
            auth_service: Auth service instance
        """
        self.auth_service = auth_service or get_auth_service()
    
    async def __call__(
        self,
        request: Request,
        credentials: HTTPAuthorizationCredentials = Depends(security),
    ) -> TokenPayload:
        """Validate JWT and extract token payload.
        
        Args:
            request: FastAPI request
            credentials: HTTP Authorization header credentials
            
        Returns:
            TokenPayload with validated claims
            
        Raises:
            HTTPException: If token invalid or missing
        """
        if not credentials:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authorization header missing",
                headers={"WWW-Authenticate": "Bearer"},
            )
        
        token = credentials.credentials
        
        try:
            # Verify token
            token_payload = self.auth_service.verify_token(token)
            
            # Store in request state for downstream use
            request.state.token_payload = token_payload
            request.state.application_id = token_payload.application_id
            request.state.user_id = token_payload.user_id
            
            return token_payload
            
        except TokenExpiredError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has expired",
                headers={"WWW-Authenticate": "Bearer"},
            )
        except InvalidTokenError_ as e:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(e),
                headers={"WWW-Authenticate": "Bearer"},
            )


async def verify_token_dependency(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> TokenPayload:
    """Dependency for token verification.
    
    Usage:
        @router.get("/protected")
        async def protected_endpoint(token: TokenPayload = Depends(verify_token_dependency)):
            ...
    """
    auth_service = get_auth_service()
    
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header missing",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    try:
        token_payload = auth_service.verify_token(credentials.credentials)
        request.state.token_payload = token_payload
        request.state.application_id = token_payload.application_id
        request.state.user_id = token_payload.user_id
        return token_payload
    except TokenExpiredError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except InvalidTokenError_ as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e),
            headers={"WWW-Authenticate": "Bearer"},
        )


# Convenience dependency for protected routes
# Note: RequireAuth is the callable function, use as: Depends(RequireAuth)
RequireAuth = verify_token_dependency


def get_current_token_payload(request: Request) -> TokenPayload:
    """Get token payload from request state.
    
    Usage:
        @router.get("/protected")
        async def protected_endpoint(payload: TokenPayload = Depends(get_current_token_payload)):
            ...
    """
    if not hasattr(request.state, "token_payload"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )
    return request.state.token_payload


def require_scope(scope: str):
    """Dependency factory to require specific scope.
    
    Usage:
        @router.post("/accounts")
        async def create_account(
            token: TokenPayload = Depends(require_scope("write:accounts"))
        ):
            ...
    """
    async def _check_scope(
        request: Request,
        credentials: HTTPAuthorizationCredentials = Depends(security),
    ) -> TokenPayload:
        token_payload = await verify_token_dependency(request, credentials)
        
        if not token_payload.has_scope(scope):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required scope: {scope}",
            )
        
        return token_payload
    
    return _check_scope


def require_permission(permission: str):
    """Dependency factory to require specific permission.
    
    Usage:
        @router.delete("/accounts/{id}")
        async def delete_account(
            token: TokenPayload = Depends(require_permission("accounts:delete"))
        ):
            ...
    """
    async def _check_permission(
        request: Request,
        credentials: HTTPAuthorizationCredentials = Depends(security),
    ) -> TokenPayload:
        token_payload = await verify_token_dependency(request, credentials)
        
        if not token_payload.has_permission(permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required permission: {permission}",
            )
        
        return token_payload
    
    return _check_permission


def require_role(role: str):
    """Dependency factory to require specific role.
    
    Usage:
        @router.post("/admin/action")
        async def admin_action(
            token: TokenPayload = Depends(require_role("admin"))
        ):
            ...
    """
    async def _check_role(
        request: Request,
        credentials: HTTPAuthorizationCredentials = Depends(security),
    ) -> TokenPayload:
        token_payload = await verify_token_dependency(request, credentials)
        
        if role not in token_payload.roles and "admin" not in token_payload.roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required role: {role}",
            )
        
        return token_payload
    
    return _check_role


class RLSAuthMixin:
    """Mixin for repository classes to handle RLS from request context."""
    
    @staticmethod
    def get_application_id(request: Request) -> Optional[UUID]:
        """Get application_id from request state."""
        return getattr(request.state, "application_id", None)
    
    @staticmethod
    def get_user_id(request: Request) -> Optional[UUID]:
        """Get user_id from request state."""
        return getattr(request.state, "user_id", None)
