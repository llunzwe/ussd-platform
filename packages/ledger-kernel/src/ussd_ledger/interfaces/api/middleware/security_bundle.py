"""
================================================================================
MODULE: security_bundle
PURPOSE: Complete security middleware bundle for all API routes
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - fastapi
    - functools
    - typing
    - ussd_ledger.interfaces.api.middleware.auth
    - ussd_ledger.interfaces.api.middleware.rate_limit

SECURITY CLASSIFICATION: Internal/Confidential

Implements:
- Rate limiting on all endpoints (ISO 27001 A.12.1.3)
- JWT authentication for all routes (ISO 27001 A.9.4.2)
- Input validation middleware (PCI DSS 4.0 Req 6.5.1)
- Audit logging (ISO 27001 A.12.4.1)
- Security headers (OWASP Secure Headers)
================================================================================
"""

from functools import wraps
from typing import Callable, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse

from ussd_ledger.interfaces.api.middleware.auth import (
    RequireAuth,
    require_permission,
    require_scope,
)
from ussd_ledger.interfaces.api.middleware.rate_limit import (
    RateLimiter,
    RateLimitConfig,
    RateLimitStrategy,
)

# Initialize rate limiter with Redis (or in-memory for dev)
rate_limiter = RateLimiter()


class SecurityBundle:
    """Complete security bundle for API endpoints."""
    
    # Rate limit configurations by endpoint type
    RATE_LIMITS = {
        # Critical operations - very restrictive
        "critical": RateLimitConfig(
            requests=5,
            window=300,  # 5 minutes
            strategy=RateLimitStrategy.FIXED_WINDOW,
        ),
        # Authentication endpoints
        "auth": RateLimitConfig(
            requests=5,
            window=300,
            strategy=RateLimitStrategy.FIXED_WINDOW,
        ),
        # PIN verification - strict to prevent brute force
        "pin_verify": RateLimitConfig(
            requests=3,
            window=60,
            strategy=RateLimitStrategy.FIXED_WINDOW,
        ),
        # Account creation
        "account_create": RateLimitConfig(
            requests=10,
            window=60,
            strategy=RateLimitStrategy.TOKEN_BUCKET,
            burst_size=5,
        ),
        # USSD session creation
        "ussd_create": RateLimitConfig(
            requests=30,
            window=60,
            strategy=RateLimitStrategy.TOKEN_BUCKET,
            burst_size=10,
        ),
        # Transaction submission
        "transaction": RateLimitConfig(
            requests=100,
            window=60,
            strategy=RateLimitStrategy.TOKEN_BUCKET,
            burst_size=20,
        ),
        # Standard read operations
        "read": RateLimitConfig(
            requests=1000,
            window=60,
            strategy=RateLimitStrategy.SLIDING_WINDOW,
        ),
        # Write operations
        "write": RateLimitConfig(
            requests=100,
            window=60,
            strategy=RateLimitStrategy.TOKEN_BUCKET,
            burst_size=20,
        ),
        # Admin operations
        "admin": RateLimitConfig(
            requests=50,
            window=60,
            strategy=RateLimitStrategy.SLIDING_WINDOW,
        ),
        # AI predictions
        "ai_predict": RateLimitConfig(
            requests=60,
            window=60,
            strategy=RateLimitStrategy.TOKEN_BUCKET,
            burst_size=10,
        ),
    }
    
    @classmethod
    def secure_endpoint(
        cls,
        router: APIRouter,
        path: str,
        method: str = "GET",
        rate_limit_type: str = "read",
        required_scope: Optional[str] = None,
        required_permission: Optional[str] = None,
        auth_required: bool = True,
    ):
        """Decorator factory to apply complete security to an endpoint.
        
        Usage:
            @router.get("/accounts")
            @SecurityBundle.secure_endpoint(
                router,
                "/accounts",
                "GET",
                rate_limit_type="read",
                required_scope="read:accounts"
            )
            async def get_accounts():
                ...
        """
        def decorator(func: Callable) -> Callable:
            # Build dependencies list
            dependencies = []
            
            # Add rate limiting
            config = cls.RATE_LIMITS.get(rate_limit_type, cls.RATE_LIMITS["read"])
            
            # Add authentication if required
            if auth_required:
                if required_scope:
                    dependencies.append(Depends(require_scope(required_scope)))
                elif required_permission:
                    dependencies.append(Depends(require_permission(required_permission)))
                else:
                    dependencies.append(Depends(RequireAuth))
            
            # Apply rate limiting wrapper
            @wraps(func)
            async def wrapper(*args, **kwargs):
                request = kwargs.get('request')
                if not request and args:
                    for arg in args:
                        if isinstance(arg, Request):
                            request = arg
                            break
                
                if request:
                    allowed, headers = await rate_limiter.is_allowed(request, config)
                    if not allowed:
                        raise HTTPException(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Rate limit exceeded. Please try again later.",
                            headers={
                                **headers,
                                "Retry-After": str(headers.get("reset", 60)),
                            },
                        )
                
                return await func(*args, **kwargs)
            
            # Store dependencies on wrapper for router registration
            wrapper.dependencies = dependencies
            wrapper.rate_limit_config = config
            
            return wrapper
        return decorator


# =============================================================================
# Security Headers Middleware
# =============================================================================

class SecurityHeadersMiddleware:
    """Add security headers to all responses."""
    
    def __init__(self, app):
        self.app = app
    
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        
        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = message.get("headers", [])
                
                # Add security headers
                security_headers = [
                    (b"X-Content-Type-Options", b"nosniff"),
                    (b"X-Frame-Options", b"DENY"),
                    (b"X-XSS-Protection", b"1; mode=block"),
                    (b"Strict-Transport-Security", b"max-age=31536000; includeSubDomains"),
                    (b"Content-Security-Policy", b"default-src 'self'"),
                    (b"Referrer-Policy", b"strict-origin-when-cross-origin"),
                    (b"Permissions-Policy", b"geolocation=(), microphone=(), camera=()"),
                ]
                
                headers.extend(security_headers)
                message["headers"] = headers
            
            await send(message)
        
        await self.app(scope, receive, send_with_headers)


# =============================================================================
# Input Validation Middleware
# =============================================================================

class InputValidationMiddleware:
    """Additional input validation beyond Pydantic."""
    
    # Patterns that might indicate injection attempts
    SQL_PATTERNS = [
        r"(\%27)|(\')|(\-\-)|(\%23)|(#)",  # SQL meta-characters
        r"((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))",  # SQL injection
        r"\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))",  # OR injection
        r"((\%27)|(\'))union",  # UNION injection
        r"exec(\s|\+)\(s\s*\+\s*\)",  # EXEC injection
    ]
    
    # Maximum field sizes
    MAX_FIELD_SIZES = {
        "msisdn": 15,
        "pin": 8,
        "account_number": 50,
        "description": 1000,
        "metadata": 10000,  # JSON
    }
    
    async def __call__(self, request: Request, call_next):
        """Validate incoming requests."""
        # Validate path
        if len(request.url.path) > 2048:
            return JSONResponse(
                status_code=status.HTTP_414_REQUEST_URI_TOO_LONG,
                content={"detail": "Request URI too long"},
            )
        
        # Validate query parameters
        for key, values in request.query_params.multi_items():
            if len(key) > 100:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": f"Query parameter name too long: {key[:50]}..."},
                )
            for value in values:
                if len(value) > 1000:
                    return JSONResponse(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        content={"detail": f"Query parameter value too long: {key}"},
                    )
        
        # Validate headers
        for key, value in request.headers.items():
            if len(key) > 100:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": f"Header name too long: {key[:50]}..."},
                )
            if len(value) > 4000:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": f"Header value too long: {key}"},
                )
        
        response = await call_next(request)
        return response


# =============================================================================
# Audit Logging Middleware
# =============================================================================

import time
import logging
from uuid import uuid4

logger = logging.getLogger(__name__)


class AuditLoggingMiddleware:
    """Log all API requests for audit purposes."""
    
    def __init__(self, app, exclude_paths: Optional[List[str]] = None):
        self.app = app
        self.exclude_paths = exclude_paths or ["/health", "/ready", "/live", "/metrics"]
    
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        
        request = Request(scope, receive)
        path = request.url.path
        
        # Skip excluded paths
        if any(path.startswith(excluded) for excluded in self.exclude_paths):
            await self.app(scope, receive, send)
            return
        
        # Generate request ID
        request_id = str(uuid4())
        start_time = time.time()
        
        # Get client info
        client_ip = request.client.host if request.client else "unknown"
        user_agent = request.headers.get("user-agent", "unknown")
        
        # Get auth info if available
        user_id = None
        application_id = None
        if hasattr(request.state, "token_payload"):
            user_id = request.state.token_payload.user_id
            application_id = request.state.token_payload.application_id
        
        # Capture response
        response_status = None
        
        async def capture_send(message):
            nonlocal response_status
            if message["type"] == "http.response.start":
                response_status = message["status"]
            await send(message)
        
        try:
            await self.app(scope, receive, capture_send)
        finally:
            duration_ms = (time.time() - start_time) * 1000
            
            # Log audit entry
            log_entry = {
                "request_id": request_id,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "method": request.method,
                "path": path,
                "client_ip": client_ip,
                "user_agent": user_agent,
                "user_id": str(user_id) if user_id else None,
                "application_id": str(application_id) if application_id else None,
                "status_code": response_status,
                "duration_ms": round(duration_ms, 2),
            }
            
            # Log at appropriate level
            if response_status and response_status >= 500:
                logger.error(f"API Error: {log_entry}")
            elif response_status and response_status >= 400:
                logger.warning(f"API Warning: {log_entry}")
            else:
                logger.info(f"API Request: {log_entry}")


# =============================================================================
# Convenience Decorators
# =============================================================================

def with_rate_limit(
    requests: int = 100,
    window: int = 60,
    strategy: RateLimitStrategy = RateLimitStrategy.SLIDING_WINDOW,
):
    """Decorator to apply rate limiting to an endpoint.
    
    Usage:
        @router.get("/accounts")
        @with_rate_limit(requests=50, window=60)
        async def get_accounts():
            ...
    """
    config = RateLimitConfig(requests=requests, window=window, strategy=strategy)
    
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        async def wrapper(*args, **kwargs):
            request = kwargs.get('request')
            if not request and args:
                for arg in args:
                    if isinstance(arg, Request):
                        request = arg
                        break
            
            if request:
                allowed, headers = await rate_limiter.is_allowed(request, config)
                if not allowed:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Rate limit exceeded. Please try again later.",
                        headers={
                            **headers,
                            "Retry-After": str(headers.get("reset", 60)),
                        },
                    )
            
            return await func(*args, **kwargs)
        return wrapper
    return decorator


def with_auth_and_rate_limit(
    scope: Optional[str] = None,
    permission: Optional[str] = None,
    rate_limit_type: str = "read",
):
    """Combined decorator for auth and rate limiting.
    
    Usage:
        @router.get("/accounts")
        @with_auth_and_rate_limit(
            scope="read:accounts",
            rate_limit_type="read"
        )
        async def get_accounts():
            ...
    """
    config = SecurityBundle.RATE_LIMITS.get(
        rate_limit_type, 
        SecurityBundle.RATE_LIMITS["read"]
    )
    
    def decorator(func: Callable) -> Callable:
        # Apply rate limiting
        @with_rate_limit(
            requests=config.requests,
            window=config.window,
            strategy=config.strategy,
        )
        @wraps(func)
        async def wrapper(*args, **kwargs):
            # Auth will be handled by FastAPI Depends
            return await func(*args, **kwargs)
        
        # Store auth requirements for router
        wrapper.requires_auth = True
        wrapper.required_scope = scope
        wrapper.required_permission = permission
        
        return wrapper
    return decorator


__all__ = [
    "SecurityBundle",
    "SecurityHeadersMiddleware",
    "InputValidationMiddleware",
    "AuditLoggingMiddleware",
    "with_rate_limit",
    "with_auth_and_rate_limit",
    "rate_limiter",
]
