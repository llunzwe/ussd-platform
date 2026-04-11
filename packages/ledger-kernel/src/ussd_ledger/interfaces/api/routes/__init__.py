"""
API routes collection for USSD platform.

Routes:
    - ai: AI/ML prediction endpoints
    - applications: Application management
    - audit: Audit logging
    - auth: Authentication endpoints
    - compliance: GDPR, SOX compliance
    - feature_flags: Feature flag management
    - gdpr: GDPR-specific endpoints
    - health: Health checks
    - messaging: SMS/WhatsApp messaging
    - pin: PIN management
    - routing: USSD routing
    - sessions_debug: Debug tools
    - sox: SOX compliance
    - ussd: USSD session handling
    - webhooks: Webhook handlers

SECURITY CLASSIFICATION: Internal/Confidential
"""

from . import (
    ai,
    applications,
    audit,
    auth,
    compliance,
    feature_flags,
    gdpr,
    health,
    messaging,
    pin,
    routing,
    sessions_debug,
    sox,
    ussd,
    webhooks,
)

__all__ = [
    "ai",
    "applications",
    "audit",
    "auth",
    "compliance",
    "feature_flags",
    "gdpr",
    "health",
    "messaging",
    "pin",
    "routing",
    "sessions_debug",
    "sox",
    "ussd",
    "webhooks",
]
