"""
================================================================================
MODULE: middleware (package)
PURPOSE: API middleware collection for security and monitoring
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

SUBMODULES:
    - auth: JWT authentication and RBAC
    - rate_limit: Rate limiting with multiple strategies
    - security_bundle: Combined security middleware bundle
    - webhook_signature: HMAC signature verification

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from ussd_ledger.interfaces.api.middleware.auth import (
    JWTAuthMiddleware,
    RequireAuth,
    get_current_token_payload,
    verify_token_dependency,
)
from ussd_ledger.interfaces.api.middleware.rate_limit import (
    RateLimitConfig,
    RateLimitMiddleware,
    RateLimitStrategy,
    RateLimiter,
    get_default_limiter,
)
from ussd_ledger.interfaces.api.middleware.webhook_signature import (
    AfricasTalkingSignatureVerifier,
    SignatureConfig,
    WebhookSigner,
    WebhookSignatureDependency,
    WebhookSignatureMiddleware,
    create_signature_header,
    generate_webhook_secret,
    load_signature_config,
)

__all__ = [
    # Auth
    "JWTAuthMiddleware",
    "RequireAuth",
    "get_current_token_payload",
    "verify_token_dependency",
    # Rate Limiting
    "RateLimitConfig",
    "RateLimitMiddleware",
    "RateLimitStrategy",
    "RateLimiter",
    "get_default_limiter",
    # Webhook Signatures
    "AfricasTalkingSignatureVerifier",
    "SignatureConfig",
    "WebhookSigner",
    "WebhookSignatureDependency",
    "WebhookSignatureMiddleware",
    "create_signature_header",
    "generate_webhook_secret",
    "load_signature_config",
]
