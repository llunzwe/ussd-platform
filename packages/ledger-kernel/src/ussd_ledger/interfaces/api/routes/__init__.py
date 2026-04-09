"""
================================================================================
MODULE: routes (package)
PURPOSE: API routes collection - SECURED VERSIONS
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 2.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

SECURED ROUTES (Production):
    - accounts_secured: Account management with JWT + rate limiting
    - ussd_secured: USSD sessions with full security
    - merchant_secured: Merchant operations with RBAC
    - batch_secured: Batch operations with permission controls

LEGACY ROUTES (Deprecation in progress):
    - accounts: Legacy account routes
    - ussd: Legacy USSD routes
    - merchant: Legacy merchant routes

OTHER ROUTES:
    - ai: AI/ML prediction endpoints
    - auth: Authentication endpoints
    - health: Health checks
    - transactions: Transaction management
    - compliance: GDPR, SOX compliance

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from . import (
    accounts,
    accounts_secured,  # NEW: JWT + rate limiting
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
    merchant_secured,  # NEW: JWT + rate limiting
    pending_transactions,
    pin,
    routing,
    sox,
    transactions,  # NEW: Complete secured implementation
    ussd,
    ussd_secured,  # SECURED: JWT + rate limiting
    webhooks,
)

__all__ = [
    "accounts",
    "accounts_secured",  # Use this for production
    "ai",
    "applications",
    "audit",
    "auth",
    "batch",
    "compliance",
    "feature_flags",
    "financial",
    "gdpr",
    "health",
    "ledger",
    "merchant",
    "merchant_secured",  # Use this for production
    "pending_transactions",
    "pin",
    "routing",
    "sox",
    "transactions",  # Now fully secured
    "ussd",
    "ussd_secured",  # Use this for production
    "webhooks",
]
