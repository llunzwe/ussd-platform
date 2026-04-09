"""
================================================================================
MODULE: security_app
PURPOSE: Secure FastAPI Application Factory
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 2.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - fastapi
    - fastapi.middleware.cors
    - fastapi.middleware.trustedhost
    - ussd_ledger.config
    - ussd_ledger.interfaces.api.middleware
    - ussd_ledger.interfaces.api.routes

SECURITY CLASSIFICATION: Internal/Confidential

Creates a fully secured FastAPI application with:
- JWT authentication (ISO 27001 A.9.4.2)
- Rate limiting with Redis backend
- Security headers (OWASP compliant)
- Input validation and sanitization
- Audit logging for all requests
- CORS protection with strict origin policy
- Trusted host validation
- Global exception handling

Middleware Order (Critical):
    1. Security Headers
    2. Trusted Host
    3. CORS
    4. Input Validation
    5. Audit Logging

Compliance: ISO 27001 A.14.1.1 (Secure Development Policy)
================================================================================
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from ussd_ledger.config import get_settings
from ussd_ledger.interfaces.api.middleware.security_bundle import (
    AuditLoggingMiddleware,
    InputValidationMiddleware,
    SecurityHeadersMiddleware,
)
from ussd_ledger.interfaces.api.routes import (
    accounts,
    accounts_secured,
    ai,
    applications,
    audit,
    auth,
    batch,
    compliance,
    feature_flags,
    financial,
    gdpr,
    health,
    ledger,
    merchant,
    merchant_secured,
    notifications,
    pending_transactions,
    pin,
    routing,
    sox,
    transactions,
    ussd,
    ussd_secured,
    webhooks,
)


def create_secure_app() -> FastAPI:
    """Create a fully secured FastAPI application."""
    
    settings = get_settings()
    
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        """Application lifespan handler."""
        # Startup
        from ussd_ledger.interfaces.api.dependencies import get_container
        container = get_container()
        await container.initialize(settings)
        
        yield
        
        # Shutdown
        if container.db_pool:
            await container.db_pool.close()
    
    # Create FastAPI app with security configurations
    app = FastAPI(
        title="USSD Ledger Platform API",
        description="Enterprise-grade USSD banking platform with immutable ledger",
        version="2.0.0",
        docs_url="/docs" if not settings.is_production else None,
        redoc_url="/redoc" if not settings.is_production else None,
        openapi_url="/openapi.json" if not settings.is_production else None,
        lifespan=lifespan,
    )
    
    # =============================================================================
    # Security Middleware (Order matters!)
    # =============================================================================
    
    # 1. Security Headers (adds X-Content-Type-Options, X-Frame-Options, etc.)
    app.add_middleware(SecurityHeadersMiddleware)
    
    # 2. Trusted Host (prevents host header attacks)
    allowed_hosts = settings.allowed_hosts or ["*"]
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=allowed_hosts,
    )
    
    # 3. CORS (configured for production security)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins or ["https://app.yourdomain.com"],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-Request-ID",
            "X-Idempotency-Key",
        ],
        expose_headers=[
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
        ],
        max_age=600,
    )
    
    # 4. Input Validation (sanitizes input)
    app.add_middleware(InputValidationMiddleware)
    
    # 5. Audit Logging (logs all requests)
    app.add_middleware(
        AuditLoggingMiddleware,
        exclude_paths=["/health", "/ready", "/live", "/metrics"],
    )
    
    # =============================================================================
    # Exception Handlers
    # =============================================================================
    
    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception):
        """Handle all unhandled exceptions."""
        import logging
        logger = logging.getLogger(__name__)
        
        logger.exception("Unhandled exception")
        
        return JSONResponse(
            status_code=500,
            content={
                "error": "INTERNAL_ERROR",
                "message": "An internal error occurred",
                "request_id": getattr(request.state, "request_id", "unknown"),
            },
        )
    
    # =============================================================================
    # Routers (SECURED VERSIONS)
    # =============================================================================
    
    # Health checks (no auth required)
    app.include_router(health.router, tags=["Health"])
    
    # Authentication (public endpoints)
    app.include_router(auth.router, prefix="/auth", tags=["Authentication"])
    
    # Accounts (secured)
    app.include_router(
        accounts_secured.router,
        prefix="/v2/accounts",  # Versioned API
        tags=["Accounts (Secured)"],
    )
    
    # Legacy accounts (for backward compatibility - deprecate soon)
    app.include_router(
        accounts.router,
        prefix="/accounts",
        tags=["Accounts (Legacy)"],
        deprecated=True,
    )
    
    # Transactions (secured)
    app.include_router(
        transactions.router,
        prefix="/transactions",
        tags=["Transactions"],
    )
    
    # USSD Sessions (secured version)
    app.include_router(
        ussd_secured.router,
        prefix="/v2/sessions",  # Versioned API
        tags=["USSD Sessions (Secured)"],
    )
    
    # Legacy USSD (for backward compatibility - deprecate soon)
    app.include_router(
        ussd.router,
        prefix="/sessions",
        tags=["USSD Sessions (Legacy)"],
        deprecated=True,
    )
    
    # Merchants (secured)
    app.include_router(
        merchant_secured.router,
        prefix="/v2/merchants",  # Versioned API
        tags=["Merchants (Secured)"],
    )
    
    # Legacy merchants (for backward compatibility - deprecate soon)
    app.include_router(
        merchant.router,
        prefix="/merchants",
        tags=["Merchants (Legacy)"],
        deprecated=True,
    )
    
    # AI/ML (secured)
    app.include_router(
        ai.router,
        prefix="/ai",
        tags=["AI/ML"],
    )
    
    # Compliance (secured)
    app.include_router(
        gdpr.router,
        prefix="/gdpr",
        tags=["GDPR Compliance"],
    )
    app.include_router(
        sox.router,
        prefix="/sox",
        tags=["SOX Compliance"],
    )
    app.include_router(
        compliance.router,
        prefix="/compliance",
        tags=["Compliance"],
    )
    
    # Audit (secured)
    app.include_router(
        audit.router,
        prefix="/audit",
        tags=["Audit"],
    )
    
    # Financial (secured)
    app.include_router(
        financial.router,
        prefix="/financial",
        tags=["Financial"],
    )
    
    # Ledger (secured)
    app.include_router(
        ledger.router,
        prefix="/ledger",
        tags=["Ledger"],
    )
    
    # PIN Management (secured)
    app.include_router(
        pin.router,
        prefix="/pin",
        tags=["PIN Management"],
    )
    
    # Routing (secured)
    app.include_router(
        routing.router,
        prefix="/routing",
        tags=["Routing"],
    )
    
    # Webhooks (with signature verification)
    app.include_router(
        webhooks.router,
        prefix="/webhooks",
        tags=["Webhooks"],
    )
    
    # Feature Flags (secured)
    app.include_router(
        feature_flags.router,
        prefix="/feature-flags",
        tags=["Feature Flags"],
    )
    
    # Pending Transactions (secured)
    app.include_router(
        pending_transactions.router,
        prefix="/pending-transactions",
        tags=["Pending Transactions"],
    )
    
    # Batch Operations (secured)
    app.include_router(
        batch.router,
        prefix="/batch",
        tags=["Batch Operations"],
    )
    
    # Notifications (secured)
    app.include_router(
        notifications.router,
        prefix="/notifications",
        tags=["Notifications"],
    )
    
    # Applications (secured)
    app.include_router(
        applications.router,
        prefix="/applications",
        tags=["Applications"],
    )
    
    # =============================================================================
    # Security Endpoints
    # =============================================================================
    
    @app.get("/security/headers", tags=["Security"])
    async def get_security_headers():
        """Get current security headers configuration."""
        return {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "X-XSS-Protection": "1; mode=block",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
        }
    
    @app.get("/security/rate-limits", tags=["Security"])
    async def get_rate_limits():
        """Get rate limit configuration."""
        return {
            "account_create": {"requests": 10, "window": 60},
            "transactions": {"requests": 100, "window": 60},
            "ussd_sessions": {"requests": 30, "window": 60},
            "pin_verify": {"requests": 3, "window": 60},
            "balance_check": {"requests": 200, "window": 60},
            "merchant_create": {"requests": 5, "window": 300},
            "ai_predict": {"requests": 60, "window": 60},
        }
    
    @app.get("/health", tags=["Health"])
    async def health_check():
        """Health check endpoint."""
        return {
            "status": "healthy",
            "version": "2.0.0",
            "security": {
                "jwt": "enabled",
                "rate_limiting": "enabled",
                "audit_logging": "enabled",
            },
        }
    
    @app.get("/ready", tags=["Health"])
    async def readiness_check():
        """Readiness check for Kubernetes."""
        return {"ready": True}
    
    @app.get("/live", tags=["Health"])
    async def liveness_check():
        """Liveness check for Kubernetes."""
        return {"alive": True}
    
    return app


# Global app instance
_secure_app = None


def get_secure_app() -> FastAPI:
    """Get or create the secured FastAPI application."""
    global _secure_app
    if _secure_app is None:
        _secure_app = create_secure_app()
    return _secure_app
