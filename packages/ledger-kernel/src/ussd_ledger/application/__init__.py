"""
================================================================================
MODULE: application
PURPOSE: Application Layer for USSD Ledger Platform implementing CQRS pattern.
         Contains command handlers (write-side) and query handlers (read-side)
         for all domain operations with full audit trail and compliance support.
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - commands (CQRS Command handlers)
    - queries (CQRS Query handlers)

ARCHITECTURE:
    - CQRS: Command and Query Responsibility Segregation
    - Unit of Work: Transaction boundary management
    - Event Sourcing: Domain event publishing

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from . import commands, queries

__all__ = [
    "commands",
    "queries",
]
